"""Opt-in pinned CCP producer / real Kubernetes controller / installed SRE CLI.

The production CCP API and scoped collector run unmodified. Strict Unix
mode also runs its production gRPC client; a distinct in-process mode
supports environments denying AF_UNIX without claiming gRPC verification.
The fixture owns all PodResources responses and GPU commands. Only the real
EndpointSlice controller creates slices. No user cluster is accepted.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlencode

import pytest

from kube_api_lab import NS, PODS, SELECTED, native_kube_lab, ports, private_write, process, wait_ready
from test_endpoint_controller_live import (
    ROOT, SERVICE_BASE, SERVICE, SLICE_BASE, SLICE_LIST, NAMES,
    endpoint_rows, file_sha256, proxy_ready, set_pod_status,
)

NODE = "endpoint-fixture-worker"
NODE_PATH = f"/api/v1/nodes/{NODE}"
CCP_SA = "ccp-transfer-reader"
AUDIT_USER = f"system:serviceaccount:{NS}:{CCP_SA}"
NODE_PODS = PODS + "?" + urlencode({"fieldSelector": f"spec.nodeName={NODE}", "limit": 100})
HARNESS = ROOT / "tests/testdata/ccp_controller_transfer_test.go"
ENV = ("SRE_KUBE_APISERVER_BIN", "SRE_ETCD_BIN", "SRE_KUBECTL_BIN",
       "SRE_KUBE_CONTROLLER_MANAGER_BIN", "SRE_ENDPOINT_ORACLE_NATIVE",
       "SRE_ENDPOINT_CONTROLLER_RCA_CLI", "SRE_CCP_REPO", "SRE_CCP_EXPECTED_SHA", "SRE_CCP_EXPECTED_TREE")


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], encoding="utf-8").strip()


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")


def compile_fixture(repo, sha, tree, private):
    assert repo != ROOT and re.fullmatch("[0-9a-f]{40}", sha) and re.fullmatch("[0-9a-f]{40}", tree)
    assert git(repo, "rev-parse", sha + "^{commit}") == sha
    assert git(repo, "rev-parse", sha + "^{tree}") == tree
    # Build from a new detached worktree, never from working-tree modifications.
    worktree = private / "ccp-source"
    binary = private / "ccp-producer.test"
    git(repo, "worktree", "add", "--detach", str(worktree), sha)
    try:
        assert git(worktree, "rev-parse", "HEAD^{tree}") == tree
        assert not git(worktree, "status", "--porcelain")
        injected = worktree / "internal/provider/sre_controller_transfer_test.go"
        assert not injected.exists()
        shutil.copyfile(HARNESS, injected)
        go = shutil.which("go")
        assert go
        env = os.environ | {"GOWORK": "off", "GOFLAGS": "", "GOTOOLCHAIN": "local"}
        subprocess.run([go, "test", "-mod=readonly", "-trimpath", "-c", "-o", str(binary),
                        "./internal/provider"], cwd=worktree, env=env, check=True, timeout=300)
        assert git(worktree, "status", "--porcelain") == "?? internal/provider/sre_controller_transfer_test.go"
        return binary, subprocess.check_output([go, "version"], text=True).strip()
    finally:
        # Only the temporary worktree created above can be removed.
        git(repo, "worktree", "remove", "--force", str(worktree))


def bind_ccp_reader(lab, private):
    def create(path, api, kind, name, fields):
        lab.admin_request("POST", path, {"apiVersion": api, "kind": kind,
                                         "metadata": {"name": name}, **fields})
    rbac = "rbac.authorization.k8s.io/v1"
    cluster = "/apis/" + rbac
    namespaced = cluster + "/namespaces/" + NS
    create(f"/api/v1/namespaces/{NS}/serviceaccounts", "v1", "ServiceAccount", CCP_SA, {})
    create(cluster + "/clusterroles", rbac, "ClusterRole", CCP_SA, {"rules": [
        {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get"], "resourceNames": [NODE]}]})
    create(namespaced + "/roles", rbac, "Role", CCP_SA, {"rules": [
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}]})
    subjects = [{"kind": "ServiceAccount", "name": CCP_SA, "namespace": NS}]
    for base, kind in ((cluster, "ClusterRole"), (namespaced, "Role")):
        binding = kind + "Binding"
        create(base + "/" + binding.lower() + "s", rbac, binding, CCP_SA,
               {"subjects": subjects, "roleRef": {"apiGroup": "rbac.authorization.k8s.io",
                                                   "kind": kind, "name": CCP_SA}})
    token = lab.kube("-n", NS, "create", "token", CCP_SA, "--duration=10m").decode().strip()
    token_file = private / "ccp.token"
    private_write(token_file, token + "\n")
    cases = [("node_get", "GET", NODE_PATH, None, 200),
             ("pods_list", "GET", NODE_PODS, None, 200),
             ("nodes_list", "GET", "/api/v1/nodes", None, 403),
             ("other_node", "GET", "/api/v1/nodes/other", None, 403),
             ("foreign_pods", "GET", "/api/v1/namespaces/default/pods", None, 403),
             ("node_patch", "PATCH", NODE_PATH, {"metadata": {"labels": {"denied": "true"}}}, 403),
             ("secrets", "GET", f"/api/v1/namespaces/{NS}/secrets", None, 403),
             ("endpoint_slices", "GET", SLICE_LIST, None, 403)]
    codes = {}
    for name, method, path, obj, expected in cases:
        code, _ = lab.request(method, path, token=token, obj=obj, patch=method == "PATCH")
        assert code == expected, (name, code)
        codes[name] = code
    return token_file, codes


def audit_rows(path):
    # The private audit log is never exported. Only completed URI/verb/status
    # and actual server timestamps are copied, and only for the collector.
    rows = []
    for line in path.read_text().splitlines() if path.exists() else []:
        event = json.loads(line)
        if event["user"]["username"] == AUDIT_USER:
            assert event["stage"] == "ResponseComplete"
            rows.append({"verb": event["verb"], "uri": event["requestURI"],
                         "code": event["responseStatus"]["code"],
                         "received_at": event["requestReceivedTimestamp"],
                         "completed_at": event["stageTimestamp"]})
    return rows


def timestamp(value):
    # Preserve the original nanosecond strings in evidence. datetime truncates
    # for this coarse check only; the SRE parser independently checks nanos.
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def run_producer(binary, private, lab, token, sha, node_uid, mode, action, *, conflict=False):
    private.mkdir(mode=0o700)
    audit = private.parent / "lab/audit.jsonl"
    before = len(audit_rows(audit))
    env = os.environ | {"SRE_CCP_RUN_DIR": str(private), "SRE_CCP_API": lab.url,
                         "SRE_CCP_CA": str(lab.ca), "SRE_CCP_TOKEN_FILE": str(token),
                         "SRE_CCP_SHA": sha, "SRE_CCP_NODE": NODE, "SRE_CCP_NODE_UID": node_uid,
                         "SRE_CCP_NAMESPACE": NS, "SRE_CCP_PODRESOURCES_MODE": mode, "SRE_CCP_EXPECT_CONFLICT": "1" if conflict else "0"}
    with (private / "fixture.log").open("wb") as log:
        proc = subprocess.Popen([str(binary), "-test.run=^TestSREControllerTransfer$",
                                 "-test.v", "-test.timeout=40s"], env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            end = time.monotonic() + 20
            while not (private / "list-ready").exists():
                assert proc.poll() is None and time.monotonic() < end, (private / "fixture.log").read_text()
                time.sleep(0.01)
            # First identity bracket must be complete before the List.
            first = audit_rows(audit)[before:]
            assert [(r["verb"], r["uri"], r["code"]) for r in first] == [
                ("get", NODE_PATH, 200), ("list", NODE_PODS, 200)]
            result = action()
            (private / "release").touch(exist_ok=False)
            assert proc.wait(timeout=15) == 0, (private / "fixture.log").read_text()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    rows = audit_rows(audit)[before:]
    assert [(r["verb"], r["uri"], r["code"]) for r in rows] == [
        ("get", NODE_PATH, 200), ("list", NODE_PODS, 200)] * 2
    return result, rows


def render_joint(group, cli, sha, node_meta, as_of):
    # Installed wheel only. Do not let PYTHONPATH shadow the installation.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env.update(PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")
    base = [str(cli), "render-endpoint-capture", str(group / "capture.json"), "--format", "rca-json"]
    args = ["--ccp-gpu-capture", str(group / "ccp.json"),
            "--endpoint-sha256", file_sha256(group / "capture.json"),
            "--gpu-sha256", file_sha256(group / "ccp.json"), "--gpu-producer-sha", sha,
            "--gpu-node", NODE, "--gpu-node-uid", node_meta["uid"], "--gpu-namespace", NS,
            "--gpu-as-of", as_of]
    def call(argv):
        result = subprocess.run(argv, env=env, capture_output=True, timeout=20, check=True, cwd=group)
        assert not result.stderr
        return result.stdout
    baseline, joint = call(base), call(base + args)
    parsed = json.loads(joint)
    context = parsed.pop("ccp_gpu_context")
    assert parsed == json.loads(baseline)
    chain = context["reported_reference_chain"]
    assert chain["status"] == "REPORTED_POD_REFERENCE_MATCH"
    assert chain["matched_pod_count"] == chain["matched_plugin_reference_count"] == chain["matched_claim_reference_count"] == 1
    flags = ("same_cluster_verified", "service_to_node_verified", "service_to_gpu_verified",
             "source_authenticated", "root_cause_verified", "recovery_verified", "collection_authorized",
             "capacity_authority", "execution_authorized", "business_impact_verified", "independently_verified")
    assert all(context[key] is False for key in flags)
    assert chain["physical_gpu_mapping_verified"] is False
    encoded = json.dumps(context)
    pod = json.loads((group / "ccp.json").read_bytes())["observation"]["references"]["Pods"][0]
    assert all(x not in encoded for x in (pod["UID"], pod["Name"], "synthetic-opaque-device", "synthetic-claim",
                                         "foreign-private", "GPU-00000000"))
    rejected = {}
    for flag, value in (("--gpu-sha256", "0"*64), ("--gpu-producer-sha", "0"*40),
                        ("--endpoint-sha256", "0"*64), ("--gpu-node-uid", "wrong-node-uid")):
        bad = args.copy()
        bad[bad.index(flag) + 1] = value
        result = subprocess.run(base + bad, env=env, capture_output=True, timeout=20, cwd=group)
        assert result.returncode == 2 and not result.stdout
        rejected[flag] = result.returncode
    (group / "baseline-rca.json").write_bytes(baseline)
    (group / "joint-rca.json").write_bytes(joint)
    write_json(group / "rejected-pins.json", rejected)


def test_ccp_producer_real_api_and_controller(tmp_path):
    if not all(os.environ.get(name) for name in ENV):
        pytest.skip("requires pinned CCP source, native Kubernetes binaries and installed SRE CLIs")
    api, etcd, kubectl, manager, native, cli, ccp = (Path(os.environ[name]).resolve(strict=True) for name in ENV[:7])
    sha, tree = (os.environ[name] for name in ENV[7:])
    mode = os.environ.get("SRE_CCP_PODRESOURCES_MODE", "unix-grpc")
    assert mode in ("unix-grpc", "in-process-fixture")
    if mode == "unix-grpc":
        # A strict attempt must fail (never skip or silently use the
        # in-process reader) before starting a control plane if AF_UNIX
        # itself is unavailable.
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM):
                pass
        except OSError as exc:
            pytest.fail(f"strict Unix-gRPC environment unavailable: AF_UNIX errno={exc.errno}")
    destination = os.environ.get("SRE_CCP_CONTROLLER_PROOF")
    sre_sha, sre_tree = git(ROOT, "rev-parse", "HEAD"), git(ROOT, "rev-parse", "HEAD^{tree}")
    if destination:
        assert sre_sha == os.environ["SRE_ENDPOINT_CONTROLLER_EXPECTED_SHA"]
        assert not git(ROOT, "status", "--porcelain")
        assert not Path(destination).resolve().is_relative_to(ROOT)
        assert not Path(destination).exists()
    evidence = tmp_path / "evidence"
    evidence.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="ccp-transfer-", dir=tmp_path) as tmp:
        private = Path(tmp)
        binary, go_version = compile_fixture(ccp, sha, tree, private)
        with native_kube_lab(private / "lab", ROOT, api, etcd, kubectl, audit_user=AUDIT_USER) as lab:
            node = lab.admin_request("POST", "/api/v1/nodes", {"apiVersion": "v1", "kind": "Node",
                "metadata": {"name": NODE}, "spec": {}})
            node_meta = json.loads(node)["metadata"]
            (evidence / "node-before.json").write_bytes(node)
            for name in NAMES:
                lab.admin_request("POST", f"{PODS}/{name}/binding", {"apiVersion": "v1", "kind": "Binding",
                    "metadata": {"name": name, "namespace": NS},
                    "target": {"apiVersion": "v1", "kind": "Node", "name": NODE}})
            set_pod_status(lab, True)
            pod_uids = {row["metadata"]["name"]: row["metadata"]["uid"]
                        for row in json.loads(lab.admin_request("GET", SELECTED))["items"]}
            assert set(pod_uids) == set(NAMES)
            service = lab.admin_request("POST", SERVICE_BASE, {"apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "checkout-api"}, "spec": {"selector": {"app": "checkout-api"},
                    "ports": [{"name": "http", "port": 80, "protocol": "TCP", "targetPort": 8080}]}})
            uid = json.loads(service)["metadata"]["uid"]
            assert not json.loads(lab.admin_request("GET", SLICE_LIST))["items"]
            token, codes = bind_ccp_reader(lab, private)
            write_json(evidence / "ccp-rbac.json", codes)
            lab.kube("apply", "-f", str(ROOT / "demo/go-endpoint/reader-role.yaml"))
            endpoint_token = lab.kube("-n", NS, "create", "token", "sre-endpoint-reader", "--duration=10m").decode().strip()
            assert endpoint_token != token.read_text().strip()
            config = json.loads(lab.config.read_text())
            config["users"][0]["user"]["token"] = endpoint_token
            reader_config = private / "endpoint-reader.json"
            private_write(reader_config, json.dumps(config))
            port = ports(1)[0]
            controller_args = [str(manager), "--controllers=endpointslice", "--leader-elect=false",
                               "--use-service-account-credentials=false", "--secure-port=0",
                               "--bind-address=127.0.0.1", "--kubeconfig=" + str(lab.config)]
            proxy_args = [str(kubectl), "--kubeconfig=" + str(reader_config), "proxy",
                          "--address=127.0.0.1", f"--port={port}"]
            target = ["--namespace", NS, "--service", "checkout-api", "--uid", uid,
                      "--expected-target-port", "8080", "--expected-selector", "app=checkout-api"]
            with process(controller_args, private / "controller.log") as controller, process(proxy_args, private / "proxy.log") as proxy:
                wait_ready(proxy, lambda: proxy_ready(port), "endpoint read-only proxy")
                for phase, ready in (("before", True), ("during", False), ("after", True)):
                    if phase != "before":
                        set_pod_status(lab, ready)
                    expected = [(name, ready) for name in NAMES]
                    wait_ready(controller, lambda: endpoint_rows(lab.admin_request("GET", SLICE_LIST), uid, pod_uids) == expected,
                               f"EndpointSlice {phase}")
                    group = evidence / phase
                    group.mkdir()
                    run_dir = private / phase
                    raw, rows = run_producer(binary, run_dir, lab, token, sha, node_meta["uid"], mode,
                        lambda: subprocess.check_output([str(native), "capture-service-endpoints", *target,
                                                       "--kube-api", f"http://127.0.0.1:{port}"], timeout=4))
                    (group / "capture.json").write_bytes(raw)
                    wire = (run_dir / "wire.json").read_bytes()
                    (group / "ccp.json").write_bytes(wire)
                    (group / "producer.log").write_bytes((run_dir / "fixture.log").read_bytes())
                    write_json(group / "api-reads.json", rows)
                    cap, obs = json.loads(raw), json.loads(wire)["observation"]
                    report, refs = cap["report"], obs["references"]
                    slices = base64.b64decode(cap["endpoint_slices_raw"])
                    assert endpoint_rows(slices, uid, pod_uids) == expected
                    assert report["ready_endpoints"] == (2 if ready else 0)
                    assert report["source_authenticated"] is False
                    assert slices == lab.admin_request("GET", SLICE_LIST + "&" + urlencode({
                        "resourceVersion": report["endpoint_slice_list_resource_version"], "resourceVersionMatch": "Exact"}))
                    admin_service = lab.admin_request("GET", SERVICE)
                    assert base64.b64decode(cap["service_before_raw"]) == admin_service == base64.b64decode(cap["service_after_raw"])
                    pod_bytes = lab.admin_request("GET", NODE_PODS)
                    pod = next(p["metadata"] for p in json.loads(pod_bytes)["items"] if p["metadata"]["name"] == NAMES[0])
                    assert refs["NodeUID"] == node_meta["uid"] and refs["NodeResourceVersion"] == node_meta["resourceVersion"]
                    assert refs["Pods"] == [{"Namespace": NS, "Name": NAMES[0], "UID": pod["uid"],
                        "ResourceVersion": pod["resourceVersion"], "NodeName": NODE, "Deleting": False}]
                    snap, read = refs["Snapshot"], report["read_timeline"][1]
                    assert timestamp(snap["StartedAt"]) <= timestamp(read["started_at"]) <= timestamp(read["completed_at"]) <= timestamp(snap["FinishedAt"])
                    assert timestamp(rows[1]["completed_at"]) <= timestamp(obs["native"]["nvml"]["StartedAt"])
                    assert timestamp(snap["FinishedAt"]) <= timestamp(rows[2]["received_at"])
                    as_of = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                    (group / "as-of.txt").write_text(as_of + "\n")
                    for name, content in (("admin-service.json", admin_service), ("admin-slices.json", slices),
                                          ("admin-pods.json", pod_bytes)):
                        (group / name).write_bytes(content)
                    replay = subprocess.check_output([str(native), "replay-service-endpoints", *target,
                        "--capture", str(group / "capture.json"), "--sha256", hashlib.sha256(raw).hexdigest()], timeout=20)
                    receipt = json.loads(replay)
                    assert receipt["status"] == "REPLAYED" and receipt["ready_endpoints"] == report["ready_endpoints"]
                    assert all(receipt[key] is False for key in ("source_authenticated", "causality_verified", "execution_authorized"))
                    (group / "replay.json").write_bytes(replay)
                    render_joint(group, cli, sha, node_meta, as_of)
                # A real Node revision change inside the actual List window must
                # fail the producer before an archive can be written.
                conflict = private / "conflict"
                def change_node():
                    started = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                    changed = lab.admin_request("PATCH", NODE_PATH,
                        {"metadata": {"labels": {"revision-fixture": "changed"}}}, patch=True)
                    completed = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                    return changed, {"started_at": started, "completed_at": completed}
                (changed, window), rows = run_producer(binary, conflict, lab, token, sha, node_meta["uid"], mode,
                    change_node, conflict=True)
                assert timestamp(rows[1]["completed_at"]) <= timestamp(window["started_at"])
                assert timestamp(window["started_at"]) <= timestamp(window["completed_at"]) <= timestamp(rows[2]["received_at"])
                write_json(evidence / "conflict-action.json", window)
                assert json.loads(changed)["metadata"]["resourceVersion"] != node_meta["resourceVersion"]
                assert not (conflict / "wire.json").exists()
                assert b"GPU_IDENTITY_CONFLICT: no partial observation" in (conflict / "fixture.log").read_bytes()
                (evidence / "node-after-conflict.json").write_bytes(changed)
                (evidence / "conflict.log").write_bytes((conflict / "fixture.log").read_bytes())
                write_json(evidence / "conflict-api-reads.json", rows)
        manifest = {"schema_version": "sre.ccp-controller-transfer-fixture/v2",
                    "sre_sha": sre_sha, "sre_tree": sre_tree, "ccp_sha": sha, "ccp_tree": tree,
                    "go_version": go_version, "harness_sha256": file_sha256(HARNESS),
                    "ccp_test_binary_sha256": file_sha256(binary),
                    "native_sre_sha256": file_sha256(native), "installed_rca_launcher_sha256": file_sha256(cli),
                    "lab_binary_sha256": {name: file_sha256(path) for name, path in zip(ENV[:4], (api, etcd, kubectl, manager), strict=True)},
                    "ready_endpoint_counts": [2, 0, 2], "real_kubernetes_api": True,
                    "real_endpointslice_controller": True, "production_ccp_tls_reader": True,
                    "podresources_mode": mode, "production_ccp_grpc_client": mode == "unix-grpc",
                    "synthetic_pod_status": True, "synthetic_grpc_server": mode == "unix-grpc",
                    "synthetic_in_process_reader": mode == "in-process-fixture",
                    "synthetic_nvml_smi": True, "node_revision_conflict_rejected": True,
                    "source_authenticated": False, "physical_gpu_mapping_verified": False,
                    "live_kind_verified": False, "workload_recovery_verified": False, "execution_authorized": False,
                    "files": {p.relative_to(evidence).as_posix(): file_sha256(p)
                              for p in sorted(evidence.rglob("*")) if p.is_file()}}
        write_json(evidence / "manifest.json", manifest)
        if destination:
            assert git(ROOT, "rev-parse", "HEAD") == sre_sha and not git(ROOT, "status", "--porcelain")
            shutil.copytree(evidence, destination)
