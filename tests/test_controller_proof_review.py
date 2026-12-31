"""Proof reader/semantic recheck tests with generated synthetic inputs.

The command double checks orchestration only. The actual controller/native
CLI/installed-wheel inputs are exercised in the downloaded-artifact CI job.
"""
import base64
import json
from pathlib import Path
import shutil
import sys

import pytest

from ccp_gpu_fixture import fixture

DEMO = Path(__file__).resolve().parents[1] / "demo/go-endpoint"
sys.path.insert(0, str(DEMO))
try:
    import verify_controller_proof as review
finally:
    sys.path.remove(str(DEMO))

SHA, TREE = "a" * 40, "b" * 40
UID = "svc-uid"


def encode(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def write(path, value):
    path.write_bytes(encode(value))


def repin(root):
    manifest = json.loads((root / "manifest.json").read_bytes())
    manifest["files"] = {name: review.sha((root / name).read_bytes()) for name in review.INVENTORY}
    write(root / "manifest.json", manifest)
    return review.sha((root / "manifest.json").read_bytes())


@pytest.fixture
def lab(tmp_path):
    root = tmp_path / "proof"
    root.mkdir()
    node = {"name": review.NODE, "uid": "node-uid", "resourceVersion": "1"}
    write(root / "admin-node.json", {"kind": "Node", "apiVersion": "v1", "metadata": node})
    write(root / "rbac.json", review.RBAC)
    uids = {name: "pod-" + str(i) for i, name in enumerate(review.PODS)}
    svc = encode({"kind": "Service", "apiVersion": "v1", "metadata": {
        "name": review.SERVICE, "namespace": review.NS, "uid": UID}})
    for i, (phase, ready) in enumerate(zip(review.PHASES, (True, False, True), strict=True)):
        folder = root / phase
        folder.mkdir()
        (folder / "admin-service.json").write_bytes(svc)
        pods, endpoints = [], []
        for n, name in enumerate(review.PODS):
            ip = f"10.244.0.{10+n}"
            pods.append({"metadata": {"name": name, "uid": uids[name], "namespace": review.NS,
                    "resourceVersion": str(i + 2), "labels": {"app": review.SERVICE}},
                    "spec": {"nodeName": review.NODE}, "status": {"phase": "Running",
                    "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
                    "podIP": ip, "podIPs": [{"ip": ip}]}})
            endpoints.append({"targetRef": {"kind": "Pod", "namespace": review.NS, "name": name, "uid": uids[name]},
                              "nodeName": review.NODE, "addresses": [ip], "conditions": {"ready": ready}})
        write(folder / "admin-pods.json", {"kind": "PodList", "apiVersion": "v1", "metadata": {},
                                        "items": pods})
        slices = encode({"kind": "EndpointSliceList", "apiVersion": "discovery.k8s.io/v1", "metadata": {},
                         "items": [{"metadata": {"namespace": review.NS, "labels": {
                            "kubernetes.io/service-name": review.SERVICE,
                            "endpointslice.kubernetes.io/managed-by": "endpointslice-controller.k8s.io"},
                            "ownerReferences": [{"kind": "Service", "apiVersion": "v1", "name": review.SERVICE,
                                                 "controller": True, "uid": UID}]},
                            "addressType": "IPv4", "ports": [{"name": "http", "protocol": "TCP", "port": 8080}],
                            "endpoints": endpoints}]})
        (folder / "admin-slices.json").write_bytes(slices)
        time = lambda seconds: f"2026-01-01T00:00:{10*i+seconds:02d}Z"
        report = {"target": {"name": review.SERVICE, "namespace": review.NS, "uid": UID},
                  "expected_selector": {"app": review.SERVICE}, "expected_target_port": 8080,
                  "ready_endpoints": 2 if ready else 0, "source_authenticated": False,
                  "classification": "READY_ENDPOINTS_OBSERVED" if ready else "NO_READY_ENDPOINTS_OBSERVED",
                  "collection_started_at": time(0), "observed_at": time(3),
                  "read_timeline": [{}, {"started_at": time(1), "completed_at": time(2)}, {}]}
        write(folder / "capture.json", {"report": report, "service_before_raw": base64.b64encode(svc).decode(),
              "service_after_raw": base64.b64encode(svc).decode(), "endpoint_slices_raw": base64.b64encode(slices).decode()})
        cap_sha = review.sha((folder / "capture.json").read_bytes())
        (folder / "capture.sha256").write_text(cap_sha + "\n")
        gpu = fixture()
        gpu["build"] = f"compute-control-panel controller-identity-fixture (commit {review.CCP_SHA}, built synthetic)"
        obs = gpu["observation"]
        obs["node_name"] = review.NODE
        refs = obs["references"]
        refs.update(Namespace=review.NS, NodeUID=node["uid"], NodeResourceVersion=node["resourceVersion"])
        refs["Pods"] = [{"Namespace": review.NS, "Name": review.PODS[0], "UID": uids[review.PODS[0]],
                         "ResourceVersion": str(i+2), "NodeName": review.NODE, "Deleting": False}]
        refs["Snapshot"]["PluginAssignments"][0].update(Namespace=review.NS, Pod=review.PODS[0], Container="checkout")
        refs["Snapshot"]["ClaimReferences"] = [{"Namespace": review.NS, "Pod": review.PODS[0],
                  "Container": "checkout", "ClaimNamespace": review.NS, "ClaimName": "synthetic-claim"}]
        refs["Snapshot"].update(StartedAt=time(1), FinishedAt=time(2))
        for row in obs["native"].values():
            row.update(StartedAt=time(0), FinishedAt=time(0))
        write(folder / "ccp-synthetic-gpu.json", gpu)
        write(folder / "replay.json", {"status": "REPLAYED", "archive_sha256": cap_sha,
               "ready_endpoints": report["ready_endpoints"], "classification": report["classification"],
               "source_authenticated": False, "causality_verified": False, "execution_authorized": False})
        base = {"baseline": phase}
        write(folder / "ccp-baseline-rca.json", base)
        context = {k: False for k in ("same_cluster_verified", "service_to_node_verified", "service_to_gpu_verified",
                   "source_authenticated", "independently_verified", "root_cause_verified",
                   "business_impact_verified", "recovery_verified", "collection_authorized", "capacity_authority",
                   "execution_authorized")}
        context["endpoint_capture_sha256"] = cap_sha
        context["gpu_observation"] = {"archive_sha256": review.sha((folder / "ccp-synthetic-gpu.json").read_bytes())}
        context["reported_reference_chain"] = {"status": "REPORTED_POD_REFERENCE_MATCH",
                  "reported_reference_windows_overlap": True,
                  "matched_pod_count": 1, "matched_plugin_reference_count": 1, "matched_claim_reference_count": 1,
                  "physical_gpu_mapping_verified": False, "node_uid_independently_verified": False,
                  "complete_occupancy_known": False}
        write(folder / "ccp-synthetic-rca.json", {**base, "ccp_gpu_context": context})
    write(root / "manifest.json", {"schema_version": "sre.endpointslice-controller-fixture/v1",
          "git_sha": SHA, "git_tree": TREE, "service_uid": UID, "pod_uids": uids,
          "ready_endpoint_counts": [2, 0, 2], "real_endpointslice_controller": True, "synthetic_pod_status": True,
          "binaries": {k: "c"*64 for k in review.BINARIES}, "files": {},
          **{key: False for key in review.FALSE_FLAGS}})
    repin(root)
    return root


def digest(root):
    return review.sha((root / "manifest.json").read_bytes())


def modify(root, name, change):
    file = root / name
    data = json.loads(file.read_bytes())
    change(data)
    write(file, data)
    return repin(root)


@pytest.fixture
def command_double(lab, monkeypatch):
    calls = []
    def run(argv, cwd):
        path = Path(argv[argv.index("--capture")+1]) if argv[1] == "replay-service-endpoints" else Path(argv[2])
        phase = path.parent.name
        assert path.is_relative_to(cwd) and not path.is_relative_to(lab)
        assert path.read_bytes() == (lab / phase / "capture.json").read_bytes()
        if argv[1] == "replay-service-endpoints":
            assert argv[argv.index("--sha256")+1] == review.sha(path.read_bytes())
            output = "replay.json"
        elif "--ccp-gpu-capture" in argv:
            gp = Path(argv[argv.index("--ccp-gpu-capture")+1])
            assert gp.read_bytes() == (lab / phase / "ccp-synthetic-gpu.json").read_bytes()
            assert argv[argv.index("--gpu-sha256")+1] == review.sha(gp.read_bytes())
            output = "ccp-synthetic-rca.json"
        else:
            output = "ccp-baseline-rca.json"
        calls.append((phase, output))
        return (lab / phase / output).read_bytes()
    monkeypatch.setattr(review, "run", run)
    return calls


def check(root, pin=None):
    return review.verify(root, pin or digest(root), SHA, TREE, Path(sys.executable), Path(sys.executable))


def test_all_three_phases_are_recomputed_from_private_staged_bytes(lab, command_double):
    result = check(lab)
    assert result["status"] == "STRUCTURALLY_LINKED" and result["files_checked"] == 29
    assert result["ready_endpoint_counts"] == [2, 0, 2]
    assert all(result[k] is False for k in ("source_authenticated", "hosted_ci_verified",
                                            "production_eligible", "execution_authorized"))
    assert len(command_double) == 9
    assert result["manifest_sha256"] == digest(lab)


@pytest.mark.parametrize("mode", ["stale-pin", "wrong-tree", "extra", "missing", "file-symlink", "phase-symlink",
                                  "duplicate-json", "wrong-member-digest", "oversize"])
def test_inventory_fail_closed(lab, tmp_path, monkeypatch, mode):
    pin, tree = digest(lab), TREE
    path = lab / "before" / "replay.json"
    if mode == "stale-pin":
        pin = "0"*64
    elif mode == "wrong-tree":
        tree = "e"*40
    elif mode == "extra":
        (lab / "extra").write_text("x")
    elif mode == "missing":
        path.unlink()
    elif mode == "file-symlink":
        other = tmp_path / "other"
        shutil.copy2(path, other)
        path.unlink()
        path.symlink_to(other)
    elif mode == "phase-symlink":
        other = tmp_path / "other"
        (lab / "before").rename(other)
        (lab / "before").symlink_to(other, target_is_directory=True)
    elif mode == "duplicate-json":
        data = (lab / "manifest.json").read_bytes().replace(b'"git_sha":', b'"git_sha":"broken","git_sha":')
        (lab / "manifest.json").write_bytes(data)
        pin = digest(lab)
    elif mode == "wrong-member-digest":
        path.write_bytes(b'{}')
    else:
        monkeypatch.setattr(review, "MAX_PROOF_BYTES", 10)
    with pytest.raises((ValueError, OSError)):
        review.read_inventory(lab, pin, SHA, tree)


@pytest.mark.parametrize("name,change,error", [
    ("during/admin-pods.json", lambda d: d["items"][0]["status"]["conditions"][0].update(status="True"), "Pod fixture"),
    ("before/admin-slices.json", lambda d: d["items"][0]["endpoints"][0]["targetRef"].update(uid="other"), "captured bytes"),
    ("before/ccp-synthetic-gpu.json", lambda d: d["observation"]["references"]["Pods"][0].update(ResourceVersion="99"), "CCP fixture identity"),
    ("before/ccp-synthetic-gpu.json", lambda d: d["observation"]["references"]["Snapshot"].update(StartedAt="2026-01-01T00:00:00Z"), "CCP fixture window"),
    ("rbac.json", lambda d: d.update(secrets=200), "RBAC"),
    ("manifest.json", lambda d: d.update(execution_authorized=True), "manifest contract"),
    ("before/ccp-synthetic-rca.json", lambda d: d["ccp_gpu_context"].update(execution_authorized=True), "joint RCA"),
])
def test_repinned_semantic_forgery_rejected(lab, command_double, name, change, error):
    pin = modify(lab, name, change)
    with pytest.raises(ValueError, match=error):
        check(lab, pin)


def test_repinned_phase_swap_rejected(lab, command_double):
    a, b, t = lab/"before", lab/"after", lab/"swap"
    a.rename(t); b.rename(a); t.rename(b)
    with pytest.raises(ValueError, match="phase chronology"):
        check(lab, repin(lab))


def test_native_replay_mismatch_rejected(lab, monkeypatch):
    monkeypatch.setattr(review, "run", lambda *_: b"{}")
    with pytest.raises(ValueError, match="native replay disagrees"):
        check(lab)


def test_duplicate_json_member_rejected_even_if_repinned(lab, command_double):
    path = lab / "before" / "admin-pods.json"
    raw = path.read_bytes().replace(b'"kind":', b'"kind":"fake","kind":')
    path.write_bytes(raw)
    with pytest.raises(ValueError, match="duplicate JSON key"):
        check(lab, repin(lab))


def test_reviewer_executable_inside_evidence_rejected(lab):
    file = lab / "before" / "replay.json"
    file.chmod(0o700)
    with pytest.raises(ValueError, match="outside the proof"):
        review.verify(lab, digest(lab), SHA, TREE, file, Path(sys.executable))
