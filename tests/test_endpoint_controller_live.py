"""Opt-in real EndpointSlice reconciler, with operator-authored Pod status.

No kubelet, network, Service proxy data plane, or application recovery claim.
Only the controller writes EndpointSlice objects. The native observer uses a
separate read-only ServiceAccount through a private loopback API proxy.
"""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.parse import urlencode

import pytest

from kube_api_lab import NS, PODS, SELECTED, native_kube_lab, ports, private_write, process, wait_ready

ROOT = Path(__file__).resolve().parents[1]
SERVICE_BASE = f"/api/v1/namespaces/{NS}/services"
SERVICE = SERVICE_BASE + "/checkout-api"
SLICE_BASE = f"/apis/discovery.k8s.io/v1/namespaces/{NS}/endpointslices"
SLICE_LIST = SLICE_BASE + "?" + urlencode({"labelSelector": "kubernetes.io/service-name=checkout-api", "limit": 129})
NAMES = tuple(f"checkout-fixture-{i}" for i in range(2))


def file_sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def set_pod_status(lab, ready):
    for i, name in enumerate(NAMES):
        address = f"10.244.0.{10 + i}"
        lab.admin_request("PATCH", f"{PODS}/{name}/status", {"status": {
            "phase": "Running", "podIP": address, "podIPs": [{"ip": address}],
            "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
        }}, patch=True)


def endpoint_rows(raw, service_uid, pod_uids):
    items = json.loads(raw)["items"]
    rows = []
    for item in items:
        meta = item["metadata"]
        assert meta["labels"]["endpointslice.kubernetes.io/managed-by"] == "endpointslice-controller.k8s.io"
        assert any(owner["kind"] == "Service" and owner["uid"] == service_uid
                   and owner["name"] == "checkout-api" and owner.get("controller") is True
                   for owner in meta["ownerReferences"])
        for ep in item["endpoints"]:
            ref = ep["targetRef"]
            assert ref["kind"] == "Pod" and ref["namespace"] == NS
            assert ref["uid"] == pod_uids[ref["name"]]
            assert ep["addresses"] == [f"10.244.0.{10 + NAMES.index(ref['name'])}"]
            assert type(ep["conditions"]["ready"]) is bool
            rows.append((ref["name"], ep["conditions"]["ready"]))
    return sorted(rows)


def proxy_ready(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", SERVICE)
        response = conn.getresponse()
        response.read()
        return response.status == 200
    finally:
        conn.close()


def test_real_endpointslice_controller_readiness_reconciliation(tmp_path):
    names = ("SRE_KUBE_APISERVER_BIN", "SRE_ETCD_BIN", "SRE_KUBECTL_BIN",
             "SRE_KUBE_CONTROLLER_MANAGER_BIN", "SRE_ENDPOINT_ORACLE_NATIVE")
    if not all(os.environ.get(name) for name in names):
        pytest.skip("requires real apiserver/etcd/kubectl/controller-manager and exact native CLI")
    api, etcd, kubectl, manager, native = (Path(os.environ[name]).resolve(strict=True) for name in names)
    destination = os.environ.get("SRE_ENDPOINT_CONTROLLER_PROOF")
    def git(*args):
        return subprocess.check_output(["git", "-C", str(ROOT), *args], text=True).strip()

    if destination:
        expected_sha = os.environ["SRE_ENDPOINT_CONTROLLER_EXPECTED_SHA"]
        assert git("rev-parse", "HEAD") == expected_sha
        assert not git("status", "--porcelain", "--untracked-files=normal")
        tree = git("rev-parse", "HEAD^{tree}")
        assert not Path(destination).resolve().is_relative_to(ROOT)
    evidence = tmp_path / "evidence"
    evidence.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="endpoint-control-", dir=tmp_path) as private:
        private = Path(private)
        with native_kube_lab(private / "lab", ROOT, api, etcd, kubectl) as lab:
            node = "endpoint-fixture-worker"
            lab.admin_request("POST", "/api/v1/nodes", {"apiVersion": "v1", "kind": "Node",
                              "metadata": {"name": node}, "spec": {}})
            # The Node and Pod status are fixture data; a Binding only supplies
            # the Pod node identity, not scheduler or runtime evidence.
            for name in NAMES:
                lab.admin_request("POST", f"{PODS}/{name}/binding", {"apiVersion": "v1", "kind": "Binding",
                                  "metadata": {"name": name, "namespace": NS},
                                  "target": {"apiVersion": "v1", "kind": "Node", "name": node}})
            set_pod_status(lab, True)
            selected = json.loads(lab.admin_request("GET", SELECTED))
            pod_uids = {row["metadata"]["name"]: row["metadata"]["uid"] for row in selected["items"]}
            assert set(pod_uids) == set(NAMES)
            service = lab.admin_request("POST", SERVICE_BASE, {"apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "checkout-api"}, "spec": {"selector": {"app": "checkout-api"},
                    "ports": [{"name": "http", "port": 80, "protocol": "TCP", "targetPort": 8080}]}})
            uid = json.loads(service)["metadata"]["uid"]
            assert not json.loads(lab.admin_request("GET", SLICE_LIST))["items"]
            lab.kube("apply", "-f", str(ROOT / "demo/go-endpoint/reader-role.yaml"))
            token = lab.kube("-n", NS, "create", "token", "sre-endpoint-reader", "--duration=10m").decode().strip()
            assert token and token != lab.reader
            config = json.loads(lab.config.read_text())
            config["users"][0]["user"]["token"] = token
            reader_config = private / "reader.json"
            private_write(reader_config, json.dumps(config))
            checks = [("service_get", "GET", SERVICE, None, 200),
                      ("slice_list", "GET", SLICE_LIST, None, 200),
                      ("service_patch", "PATCH", SERVICE, {"spec": {"selector": {"app": "denied"}}}, 403),
                      ("slice_create", "POST", SLICE_BASE, {}, 403),
                      ("pod_list", "GET", PODS, None, 403),
                      ("secrets", "GET", f"/api/v1/namespaces/{NS}/secrets", None, 403)]
            codes = {}
            for label, method, path, obj, expected in checks:
                code, _ = lab.request(method, path, token=token, obj=obj, patch=method == "PATCH")
                assert code == expected, (label, code)
                codes[label] = code
            (evidence / "rbac.json").write_text(json.dumps(codes, sort_keys=True) + "\n")
            port = ports(1)[0]
            controller_args = [str(manager), "--controllers=endpointslice", "--leader-elect=false",
                               "--use-service-account-credentials=false", "--secure-port=0",
                               "--bind-address=127.0.0.1", "--kubeconfig=" + str(lab.config)]
            proxy_args = [str(kubectl), "--kubeconfig=" + str(reader_config), "proxy",
                          "--address=127.0.0.1", f"--port={port}"]
            target = ["--namespace", NS, "--service", "checkout-api", "--uid", uid,
                      "--expected-target-port", "8080", "--expected-selector", "app=checkout-api"]
            with process(controller_args, private / "controller.log") as controller, \
                    process(proxy_args, private / "proxy.log") as proxy:
                wait_ready(proxy, lambda: proxy_ready(port), "read-only proxy")
                baseline_service = None
                for phase, ready in (("before", True), ("during", False), ("after", True)):
                    if phase != "before":
                        set_pod_status(lab, ready)
                    expected = [(name, ready) for name in NAMES]
                    wait_ready(controller, lambda: endpoint_rows(lab.admin_request("GET", SLICE_LIST), uid, pod_uids) == expected,
                               f"EndpointSlice controller {phase}")
                    group = evidence / phase
                    group.mkdir()
                    raw = subprocess.check_output([str(native), "capture-service-endpoints", *target,
                                                  "--kube-api", f"http://127.0.0.1:{port}"], timeout=25)
                    capture = json.loads(raw)
                    report = capture["report"]
                    slices = base64.b64decode(capture["endpoint_slices_raw"])
                    assert endpoint_rows(slices, uid, pod_uids) == expected
                    assert report["ready_endpoints"] == (2 if ready else 0)
                    assert report["classification"] == ("READY_ENDPOINTS_OBSERVED" if ready else "NO_READY_ENDPOINTS_OBSERVED")
                    assert report["source_authenticated"] is False
                    admin_slices = lab.admin_request("GET", SLICE_LIST + "&" + urlencode({
                        "resourceVersion": report["endpoint_slice_list_resource_version"], "resourceVersionMatch": "Exact"}))
                    assert slices == admin_slices
                    admin_service = lab.admin_request("GET", SERVICE)
                    assert base64.b64decode(capture["service_before_raw"]) == admin_service == base64.b64decode(capture["service_after_raw"])
                    assert json.loads(admin_service)["metadata"]["uid"] == uid
                    if baseline_service is None:
                        baseline_service = admin_service
                    assert admin_service == baseline_service
                    pod_bytes = lab.admin_request("GET", SELECTED)
                    pod_rows = json.loads(pod_bytes)["items"]
                    assert {row["metadata"]["name"]: row["metadata"]["uid"] for row in pod_rows} == pod_uids
                    assert all(any(c["type"] == "Ready" and c["status"] == ("True" if ready else "False")
                                   for c in row["status"]["conditions"]) for row in pod_rows)
                    archive = group / "capture.json"
                    archive.write_bytes(raw)
                    pin = hashlib.sha256(raw).hexdigest()
                    replay = subprocess.check_output([str(native), "replay-service-endpoints", *target,
                                                       "--capture", str(archive), "--sha256", pin], timeout=20)
                    receipt = json.loads(replay)
                    assert receipt["ready_endpoints"] == report["ready_endpoints"]
                    assert receipt["classification"] == report["classification"] and receipt["status"] == "REPLAYED"
                    assert all(receipt[key] is False for key in ("source_authenticated", "causality_verified", "execution_authorized"))
                    for name, blob in (("admin-service.json", admin_service), ("admin-slices.json", admin_slices),
                                       ("admin-pods.json", pod_bytes), ("replay.json", replay)):
                        (group / name).write_bytes(blob)
                    (group / "capture.sha256").write_text(pin + "\n")
            # All proof is selected explicitly; never copy the private lab tree.
            if destination:
                assert git("rev-parse", "HEAD") == expected_sha and git("rev-parse", "HEAD^{tree}") == tree
                assert not git("status", "--porcelain", "--untracked-files=normal")
                manifest = {"schema_version": "sre.endpointslice-controller-fixture/v1", "git_sha": expected_sha,
                            "git_tree": tree, "service_uid": uid, "pod_uids": pod_uids,
                            "ready_endpoint_counts": [2, 0, 2], "real_endpointslice_controller": True,
                            "synthetic_pod_status": True, "source_authenticated": False, "live_kind_verified": False,
                            "workload_recovery_verified": False, "execution_authorized": False,
                            "binaries": {name: file_sha256(binary)
                                         for name, binary in zip(names, (api, etcd, kubectl, manager, native), strict=True)},
                            "files": {p.relative_to(evidence).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                                      for p in sorted(evidence.rglob("*")) if p.is_file()}}
                (evidence / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
                shutil.copytree(evidence, destination)
