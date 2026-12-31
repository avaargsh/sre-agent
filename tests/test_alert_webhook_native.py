"""Opt-in native CLI, receiver subprocess, and TLS/HTTP acceptance.

The real-producer test uses actual Prometheus and Alertmanager processes,
a controlled local scrape target, and either HTTP fixtures or a native
Kubernetes control plane containing operator-authored workload fixtures.
"""
from contextlib import contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import selectors
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode

import pytest

from kube_api_lab import native_kube_lab

SCRIPT = Path(__file__).resolve().parents[1] / "demo/go-observe/alert_webhook.py"
NATIVE = os.environ.get("SRE_ALERT_WEBHOOK_CLI")
pytestmark = pytest.mark.skipif(not NATIVE, reason="requires exact built Go CLI")
TARGET = ["--cluster", "lab-a", "--namespace", "golden-demo", "--deployment", "checkout-api"]
QUERY = "max(checkout_request_latency_seconds)"
ALERTMANAGER = os.environ.get("SRE_ALERTMANAGER_BIN")
PROMETHEUS = os.environ.get("SRE_PROMETHEUS_BIN")
RCA_CLI = os.environ.get("SRE_ALERT_RCA_CLI")
KUBE_BINS = tuple(os.environ.get(name) for name in ("SRE_KUBE_APISERVER_BIN", "SRE_ETCD_BIN", "SRE_KUBECTL_BIN"))
RAW = b'''{
 "version":"4","status":"firing","groupKey":"g1",
 "commonLabels":{"cluster":"lab-a","namespace":"golden-demo","deployment":"checkout-api","alertname":"CheckoutLatency","severity":"sev2"},
 "commonAnnotations":{"summary":"checkout latency above SLO"},
 "alerts":[{"status":"firing","fingerprint":"0123456789abcdef","labels":{"cluster":"lab-a","namespace":"golden-demo","deployment":"checkout-api"}}]
}
'''


def openssl(root, *args):
    subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True, timeout=20)


@pytest.fixture(scope="module")
def certificates(tmp_path_factory):
    root = tmp_path_factory.mktemp("webhook-pki")
    for ca in ("ca", "other-ca"):
        openssl(root, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", f"/CN={ca}", "-keyout", f"{ca}.key",
                "-out", f"{ca}.pem", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for name, ca, extensions in (
        ("server", "ca", "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n"),
        ("client", "ca", "extendedKeyUsage=clientAuth\n"),
        ("same-ca-wrong-client", "ca", "extendedKeyUsage=clientAuth\n"),
        ("untrusted-client", "other-ca", "extendedKeyUsage=clientAuth\n"),
    ):
        openssl(root, "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
                "-keyout", f"{name}.key", "-out", f"{name}.csr")
        (root / f"{name}.ext").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n" + extensions
        )
        openssl(root, "x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.pem",
                "-CAkey", f"{ca}.key", "-CAcreateserial", "-days", "1",
                "-extfile", f"{name}.ext", "-out", f"{name}.pem")
        (root / f"{name}.key").chmod(0o600)
    der = ssl.PEM_cert_to_DER_cert((root / "client.pem").read_text())
    return root, hashlib.sha256(der).hexdigest()


def context(root, identity):
    ctx = ssl.create_default_context(cafile=root / "ca.pem")
    if identity:
        ctx.load_cert_chain(root / f"{identity}.pem", root / f"{identity}.key")
    return ctx


@contextmanager
def receiver_process(tmp_path, certificates, journal=None, index=None):
    root, pin = certificates
    spool = tmp_path / "spool"
    spool.mkdir(mode=0o700)
    token = tmp_path / "token"
    token.write_text("test-webhook-secret\n")
    token.chmod(0o600)
    args = [sys.executable, str(SCRIPT), "--port", "0", "--native-cli", str(Path(NATIVE).resolve()),
            "--spool", str(spool), "--token-file", str(token), *TARGET,
            "--tls-cert-file", str(root / "server.pem"), "--tls-key-file", str(root / "server.key"),
            "--tls-client-ca-file", str(root / "ca.pem"), "--tls-client-sha256", pin]
    if journal is not None:
        args.extend(["--resolution-auto", "--resolution-journal", str(journal)])
    if index is not None:
        args.extend(["--episode-index", str(index)])
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                assert selector.select(10), "receiver did not become ready"
            line = process.stdout.readline()
            assert line, "receiver exited before listening"
            status = json.loads(line)
            assert status["status"] == "LISTENING" and status["mutual_tls"] is True
            assert status["host"] == "127.0.0.1"
            yield status["port"], spool, root
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()


@pytest.fixture
def receiver(tmp_path, certificates):
    with receiver_process(tmp_path, certificates) as value:
        yield value


@pytest.fixture
def resolved_receiver(tmp_path, certificates):
    journal = tmp_path / "resolution-journal"
    journal.mkdir(mode=0o700)
    index = tmp_path / "episode-index"
    index.mkdir(mode=0o700)
    with receiver_process(tmp_path, certificates, journal=journal, index=index) as value:
        yield (*value, journal, index)


def post(port, root, raw, identity="client", token="test-webhook-secret"):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=context(root, identity), timeout=5)
    try:
        conn.request("POST", "/alerts", raw, {"Content-Type": "application/json", "Authorization": "Bearer " + token})
        response = conn.getresponse()
        return response.status, json.loads(response.read())
    finally:
        conn.close()


@pytest.mark.parametrize("identity", [None, "same-ca-wrong-client", "untrusted-client"])
def test_native_mtls_rejects_wrong_transport_peer(receiver, identity):
    port, spool, root = receiver
    with pytest.raises((ssl.SSLError, ConnectionError, http.client.RemoteDisconnected)):
        post(port, root, RAW, identity=identity)
    assert not list(spool.iterdir())
    # The receiver survives failed handshakes.
    assert post(port, root, RAW)[0] == 202


@pytest.mark.parametrize("raw,token,code", [
    (RAW, "incorrect", 401),
    (RAW.replace(b'"namespace":"golden-demo"', b'"namespace":"other"'), "test-webhook-secret", 422),
    (RAW.replace(b'"status":"firing"', b'"status":"resolved"'), "test-webhook-secret", 422),
    (RAW.replace(b'"status":"firing"', b'"status":"firing","status":"firing"', 1), "test-webhook-secret", 422),
])
def test_native_mtls_rejects_invalid_admission(receiver, raw, token, code):
    port, spool, root = receiver
    assert post(port, root, raw, token=token)[0] == code
    assert not list(spool.iterdir())


def test_native_mtls_no_plaintext_fallback(receiver):
    port, spool, root = receiver
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        with pytest.raises((OSError, http.client.RemoteDisconnected)):
            conn.request("POST", "/alerts", RAW, {"Content-Type": "application/json", "Authorization": "Bearer test-webhook-secret"})
            conn.getresponse()
    finally:
        conn.close()
    assert not list(spool.iterdir())
    assert post(port, root, RAW)[0] == 202


@pytest.mark.parametrize("mode", ["partial", "bad-pin", "public-key"])
def test_native_mtls_invalid_configuration_fails_before_listen(tmp_path, certificates, mode):
    root, pin = certificates
    spool = tmp_path / "spool"
    spool.mkdir(mode=0o700)
    token = tmp_path / "token"
    token.write_text("test-webhook-secret")
    token.chmod(0o600)
    key = tmp_path / "receiver.key"
    shutil.copy2(root / "server.key", key)
    key.chmod(0o644 if mode == "public-key" else 0o600)
    options = ["--tls-cert-file", str(root / "server.pem"), "--tls-key-file", str(key),
               "--tls-client-ca-file", str(root / "ca.pem"), "--tls-client-sha256", "bad" if mode == "bad-pin" else pin]
    if mode == "partial":
        options = options[:-2]
    result = subprocess.run([sys.executable, str(SCRIPT), "--port", "0", "--native-cli", str(Path(NATIVE).resolve()),
                             "--spool", str(spool), "--token-file", str(token), *TARGET, *options],
                            capture_output=True, timeout=5)
    assert result.returncode == 2 and not result.stdout
    assert not list(spool.iterdir())


def native(*args):
    completed = subprocess.run([NATIVE, *map(str, args)], capture_output=True, check=True, timeout=15)
    return completed.stdout


@pytest.fixture
def sources():
    reads = []

    class Fixture(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            reads.append(self.path)
            if self.path == "/apis/apps/v1/namespaces/golden-demo/deployments/checkout-api":
                body = {"metadata": {"uid": "d1", "name": "checkout-api", "namespace": "golden-demo", "resourceVersion": "1", "generation": 1},
                        "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "checkout-api"}}},
                        "status": {"readyReplicas": 2, "observedGeneration": 1}}
            elif self.path.startswith("/api/v1/namespaces/golden-demo/pods?"):
                body = {"metadata": {"resourceVersion": "2"}, "items": []}
            elif self.path.startswith("/api/v1/query?"):
                body = {"status": "success", "data": {"resultType": "vector", "result": [{"metric": {}, "value": [int(time.time()), "0.2"]}]}}
            else:
                self.send_error(404)
                return
            raw = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    with HTTPServer(("127.0.0.1", 0), Fixture) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}"
            yield url, reads
        finally:
            server.shutdown()
            worker.join(5)



def test_native_mtls_spool_to_reviewed_dedup_evidence(receiver, tmp_path, sources):
    port, spool, root = receiver
    first, receipt = post(port, root, RAW)
    again, replay = post(port, root, RAW)
    assert (first, again) == (202, 200)
    assert (receipt["status"], replay["status"]) == ("ACCEPTED", "REUSED")
    assert receipt["delivery_sha256"] == replay["delivery_sha256"]
    for item in (receipt, replay):
        assert item["transport_peer_authenticated"] is True
        assert item["source_authenticated"] is item["investigation_started"] is item["execution_authorized"] is False
    (delivery,) = spool.iterdir()
    alert, plan = delivery / "alert.json", delivery / "plan.json"
    assert alert.read_bytes() == RAW
    assert plan.read_bytes() == native("plan-alert", "--file", alert, *TARGET, "--out", "-")
    assert alert.stat().st_mode & 0o777 == plan.stat().st_mode & 0o777 == 0o600
    plan_json = json.loads(plan.read_bytes())
    assert plan_json["raw_sha256"] == hashlib.sha256(RAW).hexdigest()
    assert plan_json["source_authenticated"] is plan_json["authorizes_execution"] is False

    dedup = tmp_path / "dedup"
    dedup.mkdir(mode=0o700)
    url, reads = sources
    args = ["investigate-alert", "--alert-file", alert, "--plan", plan, *TARGET,
            "--kube-api", url, "--prometheus", url, "--query", QUERY, "--dedup-dir", dedup]
    collected, reused = (json.loads(native(*args)) for _ in range(2))
    assert (collected["status"], reused["status"]) == ("COLLECTED", "REUSED")
    assert len(reads) == 3
    assert collected["bundle_path"] == reused["bundle_path"]
    review = json.loads(native("verify-alert-evidence", "--alert-file", alert, "--plan", plan,
                               "--bundle", collected["bundle_path"], *TARGET, "--expected-query", QUERY))
    assert review["status"] == "STRUCTURALLY_LINKED"
    assert review["raw_alert_sha256"] == plan_json["raw_sha256"]
    assert review["incident_id"] == plan_json["incident_id"]
    assert review["evidence_count"] == 2
    assert all(review[key] is False for key in ("source_authenticated", "authorizes_execution", "root_cause_verified", "recovery_verified"))
    assert len(reads) == 3

    plan.write_bytes(b"tampered")
    assert post(port, root, RAW)[0] == 503
    assert plan.read_bytes() == b"tampered"


@pytest.mark.skipif(not RCA_CLI, reason="requires installed RCA CLI")
def test_native_mtls_spool_to_worker_rca(receiver, tmp_path, sources):
    port, spool, root = receiver
    assert post(port, root, RAW)[0] == 202
    (delivery,) = spool.iterdir()
    results = tmp_path / "results"
    results.mkdir(mode=0o700)
    url, reads = sources
    args = [sys.executable, str(SCRIPT.with_name("alert_worker.py")), "--delivery", str(delivery),
            "--results", str(results), "--native-cli", str(Path(NATIVE).resolve()),
            "--rca-cli", str(Path(RCA_CLI).absolute()), *TARGET,
            "--kube-api", url, "--prometheus", url, "--query", QUERY]
    execution = subprocess.run(args, check=True, capture_output=True, timeout=30)
    receipt = json.loads(execution.stdout)
    assert receipt["status"] == "REVIEWED" and receipt["schema_version"] == "sre.alert-worker/v2"
    assert all(receipt[key] is False for key in ("source_authenticated", "root_cause_verified", "recovery_verified", "execution_authorized"))
    assert len(reads) == 3
    (result,) = results.iterdir()
    assert result.name == delivery.name
    assert (result / "alert.json").read_bytes() == RAW
    assert (result / "plan.json").read_bytes() == (delivery / "plan.json").read_bytes()
    assert set(receipt["files"]) == {"alert.json", "plan.json", "evidence.json", "review.json", "rca.json"}
    assert all(hashlib.sha256((result / name).read_bytes()).hexdigest() == digest for name, digest in receipt["files"].items())
    assert json.loads((result / "receipt.json").read_bytes()) == receipt
    report = json.loads((result / "rca.json").read_bytes())
    assert report["independently_verified"] is report["execution_authorized"] is False
    assert len(report["evidence"]) == 2 and report["hypotheses"] == []
    rejected = subprocess.run(args, capture_output=True, timeout=10)
    assert rejected.returncode == 3 and not rejected.stdout and len(reads) == 3


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def http_get(port, path):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def wait_for(description, check, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = check()
            if result is not None:
                return result
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.25)
    pytest.fail(f"timed out waiting for {description}")


def wait_json(port, path, predicate):
    def check():
        code, raw = http_get(port, path)
        if code == 200 and predicate(json.loads(raw)):
            return raw
        return None
    return wait_for(path, check)


@contextmanager
def real_process(binary, args, log, port):
    with log.open("wb") as stream:
        with subprocess.Popen([str(Path(binary).resolve()), *args], stdout=stream, stderr=subprocess.STDOUT) as process:
            try:
                def ready():
                    if process.poll() is not None:
                        pytest.fail(f"{Path(binary).name} exited before readiness: {process.returncode}")
                    return True if http_get(port, "/-/ready")[0] == 200 else None
                wait_for(f"{Path(binary).name} ready", ready)
                yield
                assert process.poll() is None
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                # Local disposable logs, no credentials or production targets.
                print(log.name, log.read_bytes()[-8000:].decode("utf-8", errors="replace"))


@pytest.fixture
def scrape_target():
    failed = threading.Event()

    class Target(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path != "/metrics":
                self.send_error(404)
                return
            if failed.is_set():
                self.send_error(503)
                return
            body = b"# TYPE checkout_healthy gauge\ncheckout_healthy 1\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with HTTPServer(("127.0.0.1", 0), Target) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_port, failed
        finally:
            server.shutdown()
            worker.join(5)


def file_hash(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_event_supplement(lab, result, topology, query, selection, work):
    """Real TLS EventList API; operator-authored objects, not kubelet events."""
    work.mkdir(mode=0o700)
    events, admin = work / "events", work / "admin"
    events.mkdir(mode=0o700)
    admin.mkdir(mode=0o700)
    before = {p.name: file_hash(p) for p in result.iterdir()}
    pins = {"schema_version": "sre.alert-event-pins/v1", "namespace": "golden-demo",
            "incident_id": topology["incident_id"], "delivery_sha256": topology["delivery_sha256"],
            "parent_bundle_sha256": topology["parent_bundle_sha256"], "pods": []}
    for i, row in enumerate(topology["pods"]):
        name, uid = row["pod_name"], row["pod_uid"]
        scope = ["--namespace", "golden-demo", "--pod", name, "--uid", uid]
        profile = ["--kube-api", lab.url, "--ca-file", lab.ca]
        # Worker token must remain unable to obtain any EventList bytes.
        denied = subprocess.run([NATIVE, "capture-events", *scope, *map(str, profile),
                                 "--kube-token-file", str(lab.reader_file)], capture_output=True, timeout=15)
        assert denied.returncode == 3 and not denied.stdout
        raw = native("capture-events", *scope, *profile, "--kube-token-file", lab.event_reader_file)
        rv = json.loads(raw)["metadata"]["resourceVersion"]
        independent = lab.event_snapshot(uid, rv)
        assert raw == independent
        digest = hashlib.sha256(independent).hexdigest()
        report = subprocess.check_output([NATIVE, "replay-events", *scope, "--sha256", digest], input=raw, timeout=15)
        projected = json.loads(report)
        expected = [{"uid": lab.event_uid, "type": "Warning", "reason": "Unhealthy"}] if uid == lab.event_pod_uid else []
        assert projected["events"] == expected and projected["source_authenticated"] is False
        assert b"operator-authored private lab event" not in report
        pins["pods"].append({"uid": uid, "name": name, "raw_sha256": digest})
        for path, data in ((events / f"pod-{i}.raw.json", raw),
                           (events / f"pod-{i}.report.json", report),
                           (admin / f"pod-{i}.raw.json", independent)):
            path.write_bytes(data)
            path.chmod(0o600)
    (admin / "rbac.json").write_bytes(lab.event_rbac)
    pinfile = work / "pins.json"
    pinfile.write_text(json.dumps(pins, sort_keys=True) + "\n")
    pinfile.chmod(0o600)
    digest = file_hash(pinfile)
    (work / "pins.sha256").write_text(digest + "\n")
    command = [sys.executable, str(SCRIPT.with_name("render_alert_event_report.py")),
               "--worker-result", str(result), "--native-cli", str(Path(NATIVE).resolve()),
               "--expected-query", query, *selection, *TARGET,
               "--event-dir", str(events), "--event-pins", str(pinfile), "--event-pins-sha256", digest]
    rendered = subprocess.check_output(command, timeout=35)
    supplement = json.loads(rendered)
    assert supplement["status"] == "STRUCTURALLY_LINKED"
    assert supplement["topology_report"] == topology
    assert supplement["worker_receipt_sha256"] == before["receipt.json"]
    assert supplement["topology_report_sha256"] == before["topology-report.json"]
    assert supplement["event_evidence"]["warning_event_count"] == 1
    assert sorted(p["event_count"] for p in supplement["event_evidence"]["pods"]) == [0, 1]
    assert all(supplement[key] is False for key in ("event_freshness_verified", "source_authenticated",
               "root_cause_verified", "recovery_verified", "execution_authorized", "independently_verified"))
    assert b"operator-authored private lab event" not in rendered
    (work / "supplement.json").write_bytes(rendered)
    bad_pin = command[:-1] + ["0" * 64]
    denied = subprocess.run(bad_pin, capture_output=True, timeout=35)
    assert denied.returncode == 3 and not denied.stdout
    # A coordinated update to a pin is not a trust anchor. Even when a new
    # pin is supplied, the parent Pod UID/name binding must still reject it.
    bad = dict(pins)
    bad["pods"] = [dict(p) for p in pins["pods"]]
    bad["pods"][0]["uid"] = "00000000-0000-0000-0000-000000000000"
    bad_path = work / "wrong-pod-pins.json"
    bad_path.write_text(json.dumps(bad, sort_keys=True) + "\n")
    bad_path.chmod(0o600)
    bad = command[:-3] + [str(bad_path), "--event-pins-sha256", file_hash(bad_path)]
    denied = subprocess.run(bad, capture_output=True, timeout=35)
    assert denied.returncode == 3 and not denied.stdout
    bad_path.unlink()
    # Keep the native forged Reason control from the earlier synthetic
    # integration test, but use the actual API-captured raw event bytes.
    warning_index = next(i for i, pod in enumerate(pins["pods"]) if pod["uid"] == lab.event_pod_uid)
    claimed = events / f"pod-{warning_index}.report.json"
    original = claimed.read_bytes()
    forged = json.loads(original)
    forged["events"][0]["reason"] = "BackOff"
    claimed.write_text(json.dumps(forged))
    try:
        rejected = subprocess.run(command, capture_output=True, timeout=35)
        assert rejected.returncode == 3 and not rejected.stdout
    finally:
        claimed.write_bytes(original)
    assert subprocess.check_output(command, timeout=35) == rendered
    assert before == {p.name: file_hash(p) for p in result.iterdir()}
    return work


def write_producer_proof(path, files, *, delivery_sha, http_statuses, api_mode):
    """Publish only after complete live producer, fault, RCA and recovery checks."""
    path = Path(path)
    # The directory is an operator-owned, new output path. No overwrite, no
    # credential material. A manifest is the completion marker.
    path.mkdir(mode=0o700)
    hashes = {}
    for name, raw in sorted(files.items()):
        with (path / name).open("xb") as stream:
            stream.write(raw)
        hashes[name] = hashlib.sha256(raw).hexdigest()
    receipt = {
        "schema_version": "sre.real-producer-lab/v1",
        "status": "PASS",
        "fault": "local scrape target HTTP 503",
        "http_statuses": http_statuses,
        "prometheus_up": [1, 0, 1],
        "delivery_sha256": delivery_sha,
        "git_sha": subprocess.check_output(["git", "-C", str(SCRIPT.parents[2]), "rev-parse", "HEAD"], text=True).strip(),
        "binaries": {
            "alertmanager": {"sha256": file_hash(ALERTMANAGER), "version": subprocess.check_output([ALERTMANAGER, "--version"], stderr=subprocess.STDOUT, text=True).strip()},
            "prometheus": {"sha256": file_hash(PROMETHEUS), "version": subprocess.check_output([PROMETHEUS, "--version"], stderr=subprocess.STDOUT, text=True).strip()},
            "native_cli": {"sha256": file_hash(NATIVE)},
        },
        "real_alertmanager": True,
        "real_prometheus": True,
        "synthetic_kubernetes": True,
        "source_authenticated": False,
        "root_cause_verified": False,
        "production_recovery_verified": False,
        "execution_authorized": False,
        "files": hashes,
    }
    if api_mode != "fixture":
        version = "sre.real-producer-lab/v3" if "readiness-followup.json" in files else "sre.real-producer-lab/v2"
        receipt.update(schema_version=version, synthetic_kubernetes=False,
                       synthetic_workload_fixture=True, kubernetes_control_plane=True,
                       kubelet=False, controller_manager=False, scenario=api_mode)
        receipt["binaries"].update({name: {"sha256": file_hash(binary)}
                                    for name, binary in zip(("kube_apiserver", "etcd", "kubectl"), KUBE_BINS, strict=True)})
    with (path / "manifest.json").open("x") as stream:
        json.dump(receipt, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print("real producer acceptance:", json.dumps(receipt, sort_keys=True))


@pytest.fixture
def kube_lab(request, tmp_path, api_mode):
    if api_mode == "fixture":
        yield None
    else:
        # Destroy bootstrap keys, token files and etcd storage once the
        # private subprocesses exit; never add them to exported proof.
        with tempfile.TemporaryDirectory(prefix="kube-", dir=tmp_path) as private:
            with native_kube_lab(Path(private) / "lab", SCRIPT.parents[2], *KUBE_BINS) as lab:
                yield lab


@pytest.mark.parametrize("api_mode", [
    "fixture",
    *[pytest.param(mode, marks=pytest.mark.skipif(not all(KUBE_BINS), reason="requires native apiserver, etcd and kubectl"))
      for mode in ("scale-zero", "readiness")],
])
@pytest.mark.skipif(not (ALERTMANAGER and PROMETHEUS and RCA_CLI), reason="requires real Prometheus/Alertmanager binaries and installed RCA CLI")
def test_real_alertmanager_prometheus_rule_to_worker_rca(resolved_receiver, tmp_path, request, scrape_target, api_mode, kube_lab):
    """No direct /api/v2/alerts injection: a real scrape failure fires a rule."""
    webhook_port, spool, pki, resolution_journal, episode_index = resolved_receiver
    target_port, failed = scrape_target
    kube_url, kube_reads = request.getfixturevalue("sources") if kube_lab is None else (kube_lab.url, None)
    am_port, prom_port = free_port(), free_port()
    assert am_port != prom_port
    am = tmp_path / "alertmanager"
    am.mkdir(mode=0o700)
    for name in ("ca.pem", "client.pem", "client.key"):
        shutil.copy2(pki / name, am / name)
    (am / "token").write_text("test-webhook-secret\n")
    (am / "token").chmod(0o600)
    (am / "alertmanager.yml").write_text(f"""
route:
  receiver: sre-native
  group_by: [cluster, namespace, deployment]
  group_wait: 0s
  group_interval: 5s
  repeat_interval: 1h
receivers:
  - name: sre-native
    webhook_configs:
      - url: https://127.0.0.1:{webhook_port}/alerts
        send_resolved: true
        http_config:
          follow_redirects: false
          authorization:
            type: Bearer
            credentials_file: {am / "token"}
          tls_config:
            ca_file: {am / "ca.pem"}
            cert_file: {am / "client.pem"}
            key_file: {am / "client.key"}
""")
    prom = tmp_path / "prometheus"
    prom.mkdir(mode=0o700)
    (prom / "rules.yml").write_text("""
groups:
- name: checkout-fault
  rules:
  - alert: CheckoutScrapeFailed
    expr: up{job="checkout-lab"} == 0
    for: 2s
    labels:
      cluster: lab-a
      namespace: golden-demo
      deployment: checkout-api
      severity: sev2
    annotations:
      summary: checkout lab metrics scrape failed
""")
    (prom / "prometheus.yml").write_text(f"""
global:
  scrape_interval: 1s
  scrape_timeout: 1s
  evaluation_interval: 1s
rule_files:
- {prom / "rules.yml"}
alerting:
  alertmanagers:
  - static_configs:
    - targets: ['127.0.0.1:{am_port}']
scrape_configs:
- job_name: checkout-lab
  static_configs:
  - targets: ['127.0.0.1:{target_port}']
""")
    query = 'max(up{job="checkout-lab"})'
    query_path = "/api/v1/query?" + urlencode({"query": query})

    def up_is(value):
        def check(obj):
            samples = obj["data"]["result"]
            return (obj["status"] == "success" and obj["data"]["resultType"] == "vector"
                    and len(samples) == 1 and samples[0]["value"][1] == str(value))
        return check

    def firing(obj):
        return any(alert["labels"]["alertname"] == "CheckoutScrapeFailed" and alert["state"] == "firing"
                   for alert in obj["data"]["alerts"])

    def am_active(obj):
        return any(alert["labels"]["alertname"] == "CheckoutScrapeFailed" and alert["status"]["state"] == "active"
                   for alert in obj)

    proof = {}
    statuses = []
    am_args = [f"--config.file={am / 'alertmanager.yml'}", f"--storage.path={am / 'data'}",
               "--cluster.listen-address=", f"--web.listen-address=127.0.0.1:{am_port}",
               f"--web.external-url=http://127.0.0.1:{am_port}"]
    prom_args = [f"--config.file={prom / 'prometheus.yml'}", f"--storage.tsdb.path={prom / 'data'}",
                 "--storage.tsdb.retention.time=1h", f"--web.listen-address=127.0.0.1:{prom_port}",
                 f"--web.external-url=http://127.0.0.1:{prom_port}"]
    with real_process(ALERTMANAGER, am_args, am / "process.log", am_port), real_process(PROMETHEUS, prom_args, prom / "process.log", prom_port):
        statuses.append(http_get(target_port, "/metrics")[0])
        proof["healthy-query.json"] = wait_json(prom_port, query_path, up_is(1))
        proof["healthy-alerts.json"] = wait_json(prom_port, "/api/v1/alerts", lambda obj: not obj["data"]["alerts"])
        assert not list(spool.iterdir())

        if kube_lab:
            if api_mode == "readiness":
                kube_lab.attach_ownership(SCRIPT.parents[2])
                kube_lab.attach_service_topology(SCRIPT.parents[2])
            kube_lab.fault(api_mode)
            if api_mode == "readiness":
                kube_lab.attach_event_reader(SCRIPT.parents[2])
        failed.set()
        statuses.append(http_get(target_port, "/metrics")[0])
        proof["fault-query.json"] = wait_json(prom_port, query_path, up_is(0))
        proof["firing-alerts.json"] = wait_json(prom_port, "/api/v1/alerts", firing)
        proof["alertmanager-firing.json"] = wait_json(am_port, "/api/v2/alerts", am_active)
        delivery = wait_for("real Alertmanager webhook", lambda: next(iter(spool.glob("delivery-*")), None))
        assert len(list(spool.glob("delivery-*"))) == 1
        alert, plan = delivery / "alert.json", delivery / "plan.json"
        received = json.loads(alert.read_bytes())
        assert received["receiver"] == "sre-native" and received["status"] == "firing"
        assert received["version"] == "4" and received["truncatedAlerts"] == 0
        assert received["commonLabels"]["alertname"] == "CheckoutScrapeFailed"
        assert received["alerts"][0]["labels"]["job"] == "checkout-lab"
        assert all(received["commonLabels"][key] == value for key, value in
                   {"cluster": "lab-a", "namespace": "golden-demo", "deployment": "checkout-api"}.items())
        assert plan.read_bytes() == native("plan-alert", "--file", alert, *TARGET, "--out", "-")

        # Replay exact producer bytes as the authenticated lab client, then
        # submit a deliberate annotation-only variant. Neither is a second
        # producer event or an additional investigation.
        code, first = post(webhook_port, pki, alert.read_bytes())
        assert code == 200 and first["status"] == "REUSED"
        assert first["representative_delivery_sha256"] == first["delivery_sha256"] == delivery.name.removeprefix("delivery-")
        episode = first["episode_sha256"]
        marker = episode_index / ("episode-" + episode + ".json")
        marker_bytes = marker.read_bytes()
        assert json.loads(marker_bytes) == {"episode_sha256": episode, "delivery_sha256": first["delivery_sha256"]}
        variant = json.loads(alert.read_bytes())
        variant["commonAnnotations"]["summary"] += " (authenticated lab-client variant)"
        variant_raw = json.dumps(variant).encode("utf-8")
        code, second = post(webhook_port, pki, variant_raw)
        assert code == 202 and second["delivery_sha256"] != first["delivery_sha256"]
        assert second["episode_sha256"] == episode
        assert second["representative_delivery_sha256"] == first["delivery_sha256"]
        assert first["transport_peer_authenticated"] is second["transport_peer_authenticated"] is True
        assert first["source_authenticated"] is second["source_authenticated"] is False
        variant_delivery = spool / ("delivery-" + second["delivery_sha256"])
        assert (variant_delivery / "alert.json").read_bytes() == variant_raw
        assert (variant_delivery / "plan.json").read_bytes() == native(
            "plan-alert", "--file", variant_delivery / "alert.json", *TARGET, "--out", "-")
        assert marker.read_bytes() == marker_bytes

        results = tmp_path / "results"
        results.mkdir(mode=0o700)
        args = [sys.executable, str(SCRIPT.with_name("alert_worker.py")), "--delivery", str(delivery),
                "--results", str(results), "--native-cli", str(Path(NATIVE).resolve()),
                "--rca-cli", str(Path(RCA_CLI).absolute()), *TARGET, "--kube-api", kube_url,
                "--prometheus", f"http://127.0.0.1:{prom_port}", "--query", query, "--readiness-followup"]
        if kube_lab:
            args.extend(["--ca-file", str(kube_lab.ca), "--kube-token-file", str(kube_lab.reader_file)])
        worker = subprocess.run(args, capture_output=True, timeout=30)
        assert worker.returncode == 0, worker.stderr.decode(errors="replace")
        receipt = json.loads(worker.stdout)
        expected_worker = "sre.alert-worker/v3" if api_mode == "readiness" else "sre.alert-worker/v2"
        assert receipt["status"] == "REVIEWED" and receipt["schema_version"] == expected_worker
        if kube_reads is not None:
            assert len(kube_reads) == 2
        result = results / delivery.name
        for name, digest in receipt["files"].items():
            raw = (result / name).read_bytes()
            assert hashlib.sha256(raw).hexdigest() == digest
            proof[name] = raw
        proof["worker-receipt.json"] = (result / "receipt.json").read_bytes()
        assert ("readiness-followup.json" in proof) == (api_mode == "readiness")
        status = subprocess.run([sys.executable, str(SCRIPT.with_name("alert_status.py")), "--delivery", str(delivery),
                                 "--results", str(results)], check=True, capture_output=True, timeout=5)
        assert json.loads(status.stdout)["status"] == "REVIEWED"
        bundle = json.loads(proof["evidence.json"])
        report = json.loads(proof["rca.json"])
        assert bundle["hypotheses"] == []
        hypotheses = report["hypotheses"]
        if kube_lab:
            expected_id = "alert-scale-zero" if api_mode == "scale-zero" else "alert-zero-ready-running"
            kube_id = next(item["evidence_id"] for item in bundle["evidence"] if item["source"] == "kubernetes")
            assert len(hypotheses) == 1
            hypothesis = hypotheses[0]
            assert hypothesis["hypothesis_id"] == expected_id and hypothesis["supplied_status"] == "unverified"
            assert hypothesis["evidence_ids"] == [kube_id] and hypothesis["references_resolved"] is True
            assert hypothesis["missing_evidence_ids"] == hypothesis["ambiguous_evidence_ids"] == []
            if api_mode == "readiness":
                assert "does not establish a readiness probe failure" in hypothesis["statement"]
                followup = json.loads(proof["readiness-followup.json"])
                assert followup["status"] == "OBSERVED" and followup["parent_evidence_id"] == kube_id
                assert len(followup["pods"]) == 2 and all(p["ready_condition"] == "False" for p in followup["pods"])
                assert followup["root_cause_verified"] is followup["execution_authorized"] is False
                own_scope = ["--alert-file", result / "alert.json", "--plan", result / "plan.json",
                             "--bundle", result / "evidence.json", "--followup", result / "readiness-followup.json",
                             "--expected-query", query, *TARGET]
                ownership = native("followup-alert-ownership", *own_scope, "--kube-api", kube_lab.url,
                                   "--ca-file", kube_lab.ca, "--kube-token-file", kube_lab.reader_file)
                observed_ownership = json.loads(ownership)
                assert observed_ownership["status"] == "LINKED" and len(observed_ownership["chains"]) == 2
                assert len({c["replica_set"]["uid"] for c in observed_ownership["chains"]}) == 1
                ownership_files = {"ownership.json": ownership, **kube_lab.ownership_snapshots(observed_ownership)}
                own_file = tmp_path / "ownership.json"
                own_file.write_bytes(ownership)
                svc_scope = [*own_scope, "--ownership", own_file, "--service", "checkout-api",
                             "--service-uid", kube_lab.service_uid, "--expected-target-port", "8080",
                             "--expected-selector", "app=checkout-api"]
                service_topology = native("followup-alert-service", *svc_scope, "--kube-api", kube_lab.url,
                                          "--ca-file", kube_lab.ca, "--kube-token-file", kube_lab.reader_file)
                svc_report = json.loads(service_topology)
                assert svc_report["status"] == "LINKED" and svc_report["ready_endpoints"] == 0 and len(svc_report["links"]) == 2
                service_files = {"service-topology.json": service_topology, **kube_lab.service_snapshots(svc_report)}
                svc_file = tmp_path / "service-topology.json"
                svc_file.write_bytes(service_topology)
                supplement = subprocess.run(
                    [sys.executable, str(SCRIPT.with_name("render_alert_topology_report.py")),
                     "--worker-result", str(result), "--ownership", str(own_file),
                     "--service-topology", str(svc_file), "--native-cli", str(Path(NATIVE).resolve()),
                     "--expected-query", query, "--service", "checkout-api", "--service-uid", kube_lab.service_uid,
                     "--expected-target-port", "8080", "--expected-selector", "app=checkout-api", *TARGET],
                    check=True, capture_output=True, timeout=35).stdout
                summary = json.loads(supplement)
                assert summary["status"] == "STRUCTURALLY_LINKED" and summary["delivery_sha256"] == receipt["delivery_sha256"]
                assert summary["candidate"] == hypotheses[0] and summary["ready_endpoints"] == 0
                assert len(summary["pods"]) == 2 and all(row["endpoint_ready"] is False for row in summary["pods"])
                assert all(summary[key] is False for key in ("source_authenticated", "root_cause_verified",
                           "recovery_verified", "execution_authorized", "independently_verified"))
                assert json.loads((result / "receipt.json").read_bytes()) == receipt
                destination = os.environ.get("SRE_ALERT_TOPOLOGY_REPORT")
                if destination:
                    with Path(destination).open("xb") as stream:
                        stream.write(supplement)

                # Exercise the integrated v4 path in a separate, isolated
                # result store in this lab only. Preserve historical v3 proof.
                integrated_root = tmp_path / "integrated-results"
                integrated_root.mkdir(mode=0o700)
                integrated_args = list(args)
                integrated_args[integrated_args.index("--results") + 1] = str(integrated_root)
                integrated_args.remove("--readiness-followup")
                selection = ["--service", "checkout-api", "--service-uid", kube_lab.service_uid,
                             "--expected-target-port", "8080", "--expected-selector", "app=checkout-api"]
                integrated_args += ["--topology-followup", *selection]
                integrated_run = subprocess.run(integrated_args, check=True, capture_output=True, timeout=60)
                integrated = json.loads(integrated_run.stdout)
                assert integrated["schema_version"] == "sre.alert-worker/v4"
                assert integrated["delivery_sha256"] == receipt["delivery_sha256"]
                integrated_result = integrated_root / delivery.name
                assert set(p.name for p in integrated_root.iterdir()) == {delivery.name}
                assert integrated["files"] == {p.name: file_hash(p) for p in integrated_result.iterdir()
                                               if p.name != "receipt.json"}
                assert set(integrated["files"]) == {*receipt["files"], "ownership.json", "service-topology.json",
                                                   "topology-report.json"}
                assert json.loads(subprocess.check_output(
                    [sys.executable, str(SCRIPT.with_name("alert_status.py")), "--delivery", str(delivery),
                     "--results", str(integrated_root)], timeout=15))["status"] == "REVIEWED"
                reviewed_topology = subprocess.check_output(
                    [sys.executable, str(SCRIPT.with_name("render_alert_topology_report.py")),
                     "--worker-result", str(integrated_result), "--native-cli", str(Path(NATIVE).resolve()),
                     "--expected-query", query, *selection, *TARGET], timeout=35)
                assert reviewed_topology == (integrated_result / "topology-report.json").read_bytes()
                joined = json.loads(reviewed_topology)
                assert joined["schema_version"] == "sre.alert-topology-report/v3"
                assert joined["pods"] == summary["pods"] and joined["ready_endpoints"] == 0
                assert joined["candidate"]["supplied_status"] == "unverified"
                assert all(joined[key] is False for key in ("source_authenticated", "root_cause_verified",
                           "recovery_verified", "execution_authorized", "independently_verified"))
                # Separately sample the actual native API again; not a
                # self-reported worker source or an independent fault oracle.
                integrated_ownership = json.loads((integrated_result / "ownership.json").read_bytes())
                integrated_service = json.loads((integrated_result / "service-topology.json").read_bytes())
                admin_ownership = kube_lab.ownership_snapshots(integrated_ownership)
                admin_service = kube_lab.service_snapshots(integrated_service)
                for i, chain in enumerate(integrated_ownership["chains"]):
                    for key, name in (("deployment", "deployment.json"), ("replica_set", f"replicaset-{i}.json"),
                                      ("pod", f"pod-{i}.json")):
                        assert chain[key]["sha256"] == hashlib.sha256(admin_ownership[name]).hexdigest()
                assert integrated_service["service_sha256"] == hashlib.sha256(admin_service["service.json"]).hexdigest()
                assert integrated_service["endpoint_slices_sha256"] == hashlib.sha256(admin_service["endpoint-slices.json"]).hexdigest()
                event_proof = verify_event_supplement(kube_lab, integrated_result, joined, query, selection,
                                                      tmp_path / "event-proof")
                event_destination = os.environ.get("SRE_ALERT_EVENT_SUPPLEMENT_PROOF")
                if event_destination:
                    shutil.copytree(event_proof, event_destination)
                # A wrong explicitly pinned Service UID must leave only HOLD.
                denied = tmp_path / "integrated-denied"
                denied.mkdir(mode=0o700)
                rejected_args = list(integrated_args)
                rejected_args[rejected_args.index("--results") + 1] = str(denied)
                rejected_args[rejected_args.index("--service-uid") + 1] = "00000000-0000-0000-0000-000000000000"
                rejected = subprocess.run(rejected_args, capture_output=True, timeout=60)
                assert rejected.returncode == 3 and not rejected.stdout
                assert set(p.name for p in denied.iterdir()) == {".claim-" + integrated["delivery_sha256"]}
                assert json.loads(subprocess.check_output(
                    [sys.executable, str(SCRIPT.with_name("alert_status.py")), "--delivery", str(delivery),
                     "--results", str(denied)], timeout=15))["status"] == "HOLD"
                destination = os.environ.get("SRE_ALERT_WORKER_TOPOLOGY_PROOF")
                if destination:
                    exported = Path(destination)
                    exported.mkdir(mode=0o700)
                    shutil.copytree(integrated_result, exported / delivery.name)
                    for name, snapshots in (("admin-ownership", admin_ownership), ("admin-service", admin_service)):
                        folder = exported / name
                        folder.mkdir(mode=0o700)
                        for filename, data in snapshots.items():
                            (folder / filename).write_bytes(data)


        else:
            assert hypotheses == []
        assert report["independently_verified"] is report["execution_authorized"] is False
        metrics = [item for item in bundle["evidence"] if item["source"] == "prometheus"]
        assert len(metrics) == 1
        attrs = metrics[0]["attributes"]
        assert attrs["promql"] == query
        samples = json.loads(attrs["samples_json"])
        assert len(samples) == 1 and float(samples[0]["value"]) == 0
        assert all(receipt[key] is False for key in ("source_authenticated", "root_cause_verified", "recovery_verified", "execution_authorized"))
        assert subprocess.run(args, capture_output=True, timeout=10).returncode == 3
        if kube_reads is not None:
            assert len(kube_reads) == 2

        if kube_lab:
            kube_lab.recover(api_mode)
            proof.update(kube_lab.proof)
        failed.clear()
        statuses.append(http_get(target_port, "/metrics")[0])
        proof["recovered-query.json"] = wait_json(prom_port, query_path, up_is(1))
        proof["resolved-alerts.json"] = wait_json(prom_port, "/api/v1/alerts", lambda obj: not obj["data"]["alerts"])
        proof["alertmanager-resolved.json"] = wait_json(am_port, "/api/v2/alerts", lambda obj: not am_active(obj))
        assert statuses == [200, 503, 200]
        # The actual Alertmanager process must deliver a resolved webhook,
        # not merely disappear from its active-alert API.
        def published_resolution():
            entries = list(resolution_journal.iterdir())
            if len(entries) == 1 and entries[0].name.startswith("resolution-"):
                return entries[0]
            return None

        entry = wait_for("real Alertmanager resolved webhook journal", published_resolution)
        assert set(spool.iterdir()) == {delivery, variant_delivery}
        assert marker.read_bytes() == marker_bytes
        assert set(p.name for p in episode_index.iterdir()) == {"config.json", marker.name}
        assert (variant_delivery / "alert.json").read_bytes() == variant_raw
        assert set(p.name for p in entry.iterdir()) == {"firing.json", "plan.json", "resolved.json", "receipt.json"}
        assert (entry / "firing.json").read_bytes() == proof["alert.json"]
        assert (entry / "plan.json").read_bytes() == proof["plan.json"]
        resolved = json.loads((entry / "resolved.json").read_bytes())
        assert resolved["receiver"] == "sre-native" and resolved["status"] == "resolved"
        assert resolved["version"] == "4" and resolved["truncatedAlerts"] == 0
        archive_root = os.environ.get("SRE_ALERT_RESOLUTION_PROOF_ROOT")
        if archive_root:
            exported = Path(archive_root) / api_mode / entry.name
            exported.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copytree(entry, exported)
            entry = exported
        reviewed = json.loads(subprocess.run(
            [sys.executable, str(SCRIPT.with_name("alert_resolution.py")),
             "--firing", str(entry / "firing.json"), "--plan", str(entry / "plan.json"),
             "--resolved", str(entry / "resolved.json"), "--native-cli", str(Path(NATIVE).resolve()), *TARGET],
            check=True, capture_output=True, timeout=20).stdout)
        assert reviewed["status"] == "RESOLUTION_NOTIFICATION_MATCHED"
        assert reviewed["member_count"] == 1
        stored = json.loads((entry / "receipt.json").read_bytes())
        digests = [hashlib.sha256((entry / name).read_bytes()).hexdigest()
                   for name in ("firing.json", "plan.json", "resolved.json")]
        assert [reviewed[key] for key in ("firing_sha256", "plan_sha256", "resolved_sha256")] == digests
        record_key = hashlib.sha256(("sre.alert-resolution-record/v1:" + ":".join(digests)).encode("ascii")).hexdigest()
        assert entry.name == "resolution-" + record_key
        assert stored == {**reviewed, "record_sha256": record_key}
        assert all(stored[key] is False for key in ("source_authenticated", "root_cause_verified",
                   "recovery_verified", "retry_authorized", "execution_authorized"))
        assert json.loads((result / "receipt.json").read_bytes()) == receipt
        episode_root = os.environ.get("SRE_ALERT_EPISODE_PROOF_ROOT")
        if episode_root:
            episode_out = Path(episode_root) / api_mode
            episode_out.mkdir(mode=0o700, parents=True)
            (episode_out / "representative.json").write_bytes(marker_bytes)
            (episode_out / "firing-replay.json").write_text(json.dumps(first, sort_keys=True) + "\n")
            (episode_out / "variant-receipt.json").write_text(json.dumps(second, sort_keys=True) + "\n")
            (episode_out / "variant-alert.json").write_bytes(variant_raw)
            (episode_out / "variant-plan.json").write_bytes((variant_delivery / "plan.json").read_bytes())
            (episode_out / "resolution-record-key.txt").write_text(record_key + "\n")
        print("PASS actual resolved webhook journal and indexed representative replay", record_key)
    if kube_lab:
        root = os.environ.get("SRE_ALERT_KUBE_PROOF_ROOT")
        out = Path(root) / api_mode if root else tmp_path / "proof"
    else:
        out = Path(os.environ.get("SRE_ALERT_REAL_PROOF", str(tmp_path / "proof")))
    write_producer_proof(out, proof, delivery_sha=receipt["delivery_sha256"], http_statuses=statuses, api_mode=api_mode)
    expected = subprocess.check_output(["git", "-C", str(SCRIPT.parents[2]), "rev-parse", "HEAD"], text=True).strip()
    verifier = [sys.executable, str(SCRIPT.with_name("verify_real_producer_proof.py")),
                "--native-cli", str(Path(NATIVE).resolve()), "--expected-sha", expected]
    good = subprocess.run([*verifier, "--proof", str(out)], check=True, capture_output=True, timeout=20)
    check = json.loads(good.stdout)
    assert check["status"] == "STRUCTURALLY_LINKED" and check["production_eligible"] is False
    if api_mode == "readiness":
        # Separate, operator-invoked follow-up; preserve the existing worker v3
        # inventory and historical producer verifier contract.
        own_path = Path(os.environ.get("SRE_ALERT_OWNERSHIP_PROOF", str(tmp_path / "ownership-proof")))
        own_path.mkdir(mode=0o700)
        for name, raw in ownership_files.items():
            (own_path / name).write_bytes(raw)
        own_manifest = {"schema_version": "sre.alert-ownership-lab/v1", "status": "PASS",
                        "git_sha": expected, "parent_manifest_sha256": file_hash(out / "manifest.json"),
                        "synthetic_workload_fixture": True,
                        "files": {name: file_hash(own_path / name) for name in ownership_files},
                        **{k: False for k in ("source_authenticated", "root_cause_verified",
                                               "recovery_verified", "execution_authorized")}}
        (own_path / "manifest.json").write_text(json.dumps(own_manifest, sort_keys=True) + "\n")
        own_verifier = [sys.executable, str(SCRIPT.with_name("verify_alert_ownership_proof.py")),
                        "--parent", str(out), "--native-cli", str(Path(NATIVE).resolve()), "--expected-sha", expected]
        accepted = subprocess.run([*own_verifier, "--proof", str(own_path)], check=True, capture_output=True, timeout=30)
        assert json.loads(accepted.stdout)["chains"] == 2
        svc_path = Path(os.environ.get("SRE_ALERT_SERVICE_PROOF", str(tmp_path / "service-proof")))
        svc_path.mkdir(mode=0o700)
        for name, raw in service_files.items():
            (svc_path / name).write_bytes(raw)
        svc_manifest = {"schema_version": "sre.alert-service-lab/v1", "status": "PASS",
                        "git_sha": expected, "ownership_manifest_sha256": file_hash(own_path / "manifest.json"),
                        "service_uid": kube_lab.service_uid, "synthetic_workload_fixture": True,
                        "files": {name: file_hash(svc_path / name) for name in service_files},
                        **{k: False for k in ("source_authenticated", "root_cause_verified",
                                               "recovery_verified", "execution_authorized")}}
        (svc_path / "manifest.json").write_text(json.dumps(svc_manifest, sort_keys=True) + "\n")
        svc_verify = [sys.executable, str(SCRIPT.with_name("verify_alert_service_proof.py")),
                      "--parent", str(out), "--ownership", str(own_path), "--native-cli", str(Path(NATIVE).resolve()),
                      "--expected-sha", expected]
        checked = subprocess.run([*svc_verify, "--proof", str(svc_path)], check=True, capture_output=True, timeout=30)
        assert json.loads(checked.stdout)["links"] == 2
        for mode in ("wrong-target", "repinned-address"):
            broken = tmp_path / mode
            shutil.copytree(svc_path, broken)
            claim = json.loads((broken / "service-topology.json").read_bytes())
            if mode == "wrong-target":
                claim["links"][0]["pod_uid"] = "replacement"
            else:
                claim["links"][0]["address_sha256"] = "0" * 64
            (broken / "service-topology.json").write_text(json.dumps(claim, separators=(",", ":")) + "\n")
            manifest = json.loads((broken / "manifest.json").read_bytes())
            manifest["files"]["service-topology.json"] = file_hash(broken / "service-topology.json")
            (broken / "manifest.json").write_text(json.dumps(manifest))
            assert subprocess.run([*svc_verify, "--proof", str(broken)], capture_output=True, timeout=30).returncode == 3

        for mode in ("wrong-edge", "repinned-source-digest"):
            broken = tmp_path / mode
            shutil.copytree(own_path, broken)
            claim = json.loads((broken / "ownership.json").read_bytes())
            if mode == "wrong-edge":
                claim["chains"][0]["pod_controller"]["uid"] = "replacement"
            else:
                # Structurally valid but false source hash: native projection
                # alone cannot establish this, separate admin snapshot must.
                claim["chains"][0]["pod"]["sha256"] = "0" * 64
            (broken / "ownership.json").write_text(json.dumps(claim, separators=(",", ":")) + "\n")
            manifest = json.loads((broken / "manifest.json").read_bytes())
            manifest["files"]["ownership.json"] = file_hash(broken / "ownership.json")
            (broken / "manifest.json").write_text(json.dumps(manifest))
            assert subprocess.run([*own_verifier, "--proof", str(broken)], capture_output=True, timeout=30).returncode == 3

    # Fresh independent verifier subprocess rejects both a byte mutation and
    # a self-rehashed but contradictory recovery observation.
    # API timestamps may spell the same value with different trailing zeros.
    # Exercise that equivalence deterministically even when live timestamps
    # happen not to end in zero.
    equivalent = tmp_path / "equivalent-timestamp"
    shutil.copytree(out, equivalent)
    target = equivalent / "alertmanager-firing.json"
    obj = json.loads(target.read_bytes())
    stamp = obj[0]["startsAt"]
    assert stamp.endswith("Z")
    if "." in stamp:
        shorter = stamp[:-1].rstrip("0").rstrip(".") + "Z"
        stamp = shorter if shorter != stamp else stamp[:-1] + "0Z"
    else:
        stamp = stamp[:-1] + ".000Z"
    obj[0]["startsAt"] = stamp
    target.write_text(json.dumps(obj))
    marker = equivalent / "manifest.json"
    manifest = json.loads(marker.read_bytes())
    manifest["files"][target.name] = file_hash(target)
    marker.write_text(json.dumps(manifest))
    assert subprocess.run([*verifier, "--proof", str(equivalent)], capture_output=True, timeout=20).returncode == 0

    mutations = ["bytes", "repinned-recovery", "repinned-fingerprint", "repinned-start-time"]
    if kube_lab:
        mutations.extend(("repinned-kube-fault", "repinned-candidate-omission", "repinned-candidate-promotion"))
    if api_mode == "readiness":
        mutations.extend(("repinned-followup-ready", "repinned-followup-identity"))
    for mode in mutations:
        tampered = tmp_path / f"tampered-{mode}"
        shutil.copytree(out, tampered)
        name = "alertmanager-firing.json" if mode in ("repinned-fingerprint", "repinned-start-time") else "recovered-query.json"
        if mode == "repinned-kube-fault":
            name = "fault-deployment.json"
        if mode.startswith("repinned-candidate-"):
            name = "rca.json"
        if mode.startswith("repinned-followup-"):
            name = "readiness-followup.json"
        target = tampered / name
        obj = json.loads(target.read_bytes())
        if mode == "repinned-followup-ready":
            obj["pods"][0]["ready_condition"] = "True"
        elif mode == "repinned-followup-identity":
            obj["pods"][0]["uid"] = "unrelated-pod"
        elif mode == "repinned-candidate-omission":
            obj["hypotheses"] = []
        elif mode == "repinned-candidate-promotion":
            obj["hypotheses"][0]["supplied_status"] = "supported"
        elif mode == "repinned-kube-fault":
            obj["status"]["readyReplicas"] = 2
        elif mode == "repinned-start-time":
            obj[0]["startsAt"] = "2000-01-01T00:00:00Z"
        elif mode == "repinned-fingerprint":
            obj[0]["fingerprint"] = "0000000000000000"
        else:
            obj["data"]["result"][0]["value"][1] = "0"
        if mode.startswith("repinned-followup-"):
            target.write_text(json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n")
        else:
            target.write_text(json.dumps(obj))
        if mode != "bytes":
            marker = tampered / "manifest.json"
            manifest = json.loads(marker.read_bytes())
            manifest["files"][name] = file_hash(target)
            if mode.startswith(("repinned-candidate-", "repinned-followup-")):
                worker_marker = tampered / "worker-receipt.json"
                worker_receipt = json.loads(worker_marker.read_bytes())
                worker_receipt["files"][name] = file_hash(target)
                worker_marker.write_text(json.dumps(worker_receipt))
                manifest["files"][worker_marker.name] = file_hash(worker_marker)
            marker.write_text(json.dumps(manifest))
        rejected = subprocess.run([*verifier, "--proof", str(tampered)], capture_output=True, timeout=20)
        assert rejected.returncode == 3 and not rejected.stdout
    print(f"PASS offline producer evidence review and {len(mutations)} negative cases")
