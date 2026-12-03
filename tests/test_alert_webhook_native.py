"""Opt-in exact native CLI + receiver process + real TLS and HTTP fixtures.

No actual Alertmanager producer or Kubernetes cluster is simulated as live.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import selectors
import shutil
import ssl
import subprocess
import sys
import threading
import time

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "demo/go-observe/alert_webhook.py"
NATIVE = os.environ.get("SRE_ALERT_WEBHOOK_CLI")
pytestmark = pytest.mark.skipif(not NATIVE, reason="requires exact built Go CLI")
TARGET = ["--cluster", "lab-a", "--namespace", "golden-demo", "--deployment", "checkout-api"]
QUERY = "max(checkout_request_latency_seconds)"
ALERTMANAGER_IMAGE = os.environ.get("SRE_ALERTMANAGER_IMAGE")
RCA_CLI = os.environ.get("SRE_ALERT_RCA_CLI")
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


@pytest.fixture
def receiver(tmp_path, certificates):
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
    assert receipt["status"] == "REVIEWED"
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


@pytest.mark.skipif(not ALERTMANAGER_IMAGE, reason="requires disposable real Alertmanager image")
def test_real_alertmanager_to_native_spool(receiver, tmp_path):
    """Genuine Alertmanager sends its webhook; the submitted alert is synthetic."""
    port, spool, root = receiver
    config = tmp_path / "alertmanager-config"
    config.mkdir(mode=0o700)
    for name in ("ca.pem", "client.pem", "client.key"):
        shutil.copy2(root / name, config / name)
    (config / "token").write_text("test-webhook-secret\n")
    (config / "token").chmod(0o600)
    (config / "alertmanager.yml").write_text(f"""
route:
  receiver: sre-native
  group_by: [cluster, namespace, deployment]
  group_wait: 0s
  group_interval: 1m
  repeat_interval: 1m
receivers:
  - name: sre-native
    webhook_configs:
      - url: https://127.0.0.1:{port}/alerts
        send_resolved: false
        http_config:
          follow_redirects: false
          authorization:
            type: Bearer
            credentials_file: /etc/sre/token
          tls_config:
            ca_file: /etc/sre/ca.pem
            cert_file: /etc/sre/client.pem
            key_file: /etc/sre/client.key
""")
    # Only the issuer's public CA, the designated client identity and the
    # lab token are mounted. The CA key and receiver private key stay out.
    cmd = ["docker", "run", "--detach", "--network", "host",
           "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/alertmanager:rw,mode=1777",
           "--mount", f"type=bind,source={config},target=/etc/sre,readonly",
           ALERTMANAGER_IMAGE, "--config.file=/etc/sre/alertmanager.yml",
           "--storage.path=/alertmanager", "--cluster.listen-address=",
           "--web.listen-address=127.0.0.1:19093"]
    container = subprocess.check_output(cmd, text=True, timeout=180).strip()
    try:
        for _ in range(60):
            conn = http.client.HTTPConnection("127.0.0.1", 19093, timeout=2)
            try:
                conn.request("GET", "/-/ready")
                response = conn.getresponse()
                response.read()
                if response.status == 200:
                    break
            except OSError:
                pass
            finally:
                conn.close()
            time.sleep(1)
        else:
            pytest.fail("disposable Alertmanager did not become ready")
        now = datetime.now(timezone.utc)
        payload = [{"labels": {"alertname": "CheckoutLatency", "cluster": "lab-a",
                               "namespace": "golden-demo", "deployment": "checkout-api", "severity": "sev2"},
                    "annotations": {"summary": "synthetic checkout alert through real Alertmanager"},
                    "startsAt": now.isoformat(), "endsAt": (now + timedelta(minutes=5)).isoformat()}]
        conn = http.client.HTTPConnection("127.0.0.1", 19093, timeout=5)
        try:
            conn.request("POST", "/api/v2/alerts", json.dumps(payload), {"Content-Type": "application/json"})
            response = conn.getresponse()
            response.read()
            assert response.status == 200
        finally:
            conn.close()
        for _ in range(60):
            deliveries = list(spool.glob("delivery-*"))
            if deliveries:
                break
            time.sleep(1)
        else:
            pytest.fail("no admitted real Alertmanager webhook")
        (delivery,) = deliveries
        alert, plan = delivery / "alert.json", delivery / "plan.json"
        received = json.loads(alert.read_bytes())
        assert received["receiver"] == "sre-native" and received["status"] == "firing"
        assert received["version"] == "4" and received["truncatedAlerts"] == 0
        assert received["alerts"][0]["labels"] == payload[0]["labels"]
        assert plan.read_bytes() == native("plan-alert", "--file", alert, *TARGET, "--out", "-")
        assert json.loads(plan.read_bytes())["source_authenticated"] is False
    finally:
        # Capture producer logs on failure through pytest, then remove only this lab container.
        try:
            logs = subprocess.run(["docker", "logs", "--tail", "80", container], capture_output=True, text=True, timeout=15)
            print(logs.stdout, logs.stderr)
        finally:
            subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=30, check=True)
