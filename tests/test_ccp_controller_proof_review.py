"""Synthetic contract tests: strict-mode claims here are not actual gRPC runs."""
import json
from pathlib import Path
import sys

import pytest

from test_controller_proof_review import lab, encode, write, SHA, TREE

DEMO = Path(__file__).resolve().parents[1] / "demo/go-endpoint"
sys.path.insert(0, str(DEMO))
try:
    import verify_ccp_controller_proof as review
finally:
    sys.path.remove(str(DEMO))

CCP_SHA, CCP_TREE = "c"*40, "d"*40
MODE = "in-process-fixture"


def repin(root):
    manifest = json.loads((root / "manifest.json").read_bytes())
    manifest["files"] = {name: review.sha((root / name).read_bytes()) for name in review.INVENTORY}
    write(root / "manifest.json", manifest)
    return review.sha((root / "manifest.json").read_bytes())


def mutate(root, name, change):
    p = root / name
    data = json.loads(p.read_bytes())
    change(data)
    write(p, data)
    return repin(root)


def clock(second, nanos=0):
    return f"2026-01-01T00:00:{second:02d}.{nanos:09d}Z"


def rows(i):
    return [{"verb": verb, "uri": uri, "code": code,
             "received_at": clock(i+j), "completed_at": clock(i+j, 10)}
            for j, (verb, uri, code) in zip((0, 1, 7, 8), review.API_SEQUENCE, strict=True)]


def log(message):
    return f"=== RUN   TestSREControllerTransfer\n    fixture.go:1: {message}\n--- PASS: TestSREControllerTransfer (0.01s)\nPASS\n"


@pytest.fixture
def proof(lab):
    root = lab
    (root / "admin-node.json").rename(root / "node-before.json")
    node = json.loads((root / "node-before.json").read_bytes())
    node["metadata"].update(resourceVersion="42", labels={"revision-fixture": "changed"})
    write(root / "node-after-conflict.json", node)
    (root / "rbac.json").unlink()
    write(root / "ccp-rbac.json", review.RBAC)
    write(root / "conflict-api-reads.json", rows(40))
    write(root / "conflict-action.json", {"started_at": clock(43), "completed_at": clock(44)})
    (root / "conflict.log").write_text(log(f"GPU_IDENTITY_CONFLICT: no partial observation; PodResources mode={MODE}"))
    for idx, phase in enumerate(review.PHASES):
        group = root / phase
        # Reuse identity/EndpointSlice test fixture but replace the older
        # fabricated equal-time CCP representation with a separate window.
        base = idx * 12
        capture = json.loads((group / "capture.json").read_bytes())
        report = capture["report"]
        report.update(collection_started_at=clock(base+4, 10), observed_at=clock(base+5))
        report["read_timeline"][1].update(name="endpoint_slice_list", started_at=clock(base+4, 20),
                                         completed_at=clock(base+4, 30))
        write(group / "capture.json", capture)
        (group / "capture.sha256").unlink()
        cap_pin = review.sha((group / "capture.json").read_bytes())
        gpu = json.loads((group / "ccp-synthetic-gpu.json").read_bytes())
        (group / "ccp-synthetic-gpu.json").unlink()
        gpu["build"] = f"compute-control-panel controller-api-fixture (commit {CCP_SHA}, built synthetic)"
        obs = gpu["observation"]
        obs["native"]["nvml"].update(StartedAt=clock(base+2), FinishedAt=clock(base+2, 10))
        obs["native"]["nvidia_smi"].update(StartedAt=clock(base+3), FinishedAt=clock(base+3, 10))
        snap = obs["references"]["Snapshot"]
        snap.update(StartedAt=clock(base+4), FinishedAt=clock(base+6))
        snap["PluginAssignments"][0]["DeviceID"] = "synthetic-opaque-device"
        write(group / "ccp.json", gpu)
        gpu_pin = review.sha((group / "ccp.json").read_bytes())
        replay = json.loads((group / "replay.json").read_bytes())
        replay["archive_sha256"] = cap_pin
        write(group / "replay.json", replay)
        (group / "ccp-baseline-rca.json").rename(group / "baseline-rca.json")
        joint = json.loads((group / "ccp-synthetic-rca.json").read_bytes())
        (group / "ccp-synthetic-rca.json").unlink()
        joint["ccp_gpu_context"].update(endpoint_capture_sha256=cap_pin, gpu_observation={"archive_sha256": gpu_pin})
        write(group / "joint-rca.json", joint)
        write(group / "api-reads.json", rows(base))
        (group / "as-of.txt").write_text(clock(base+9)+"\n")
        (group / "producer.log").write_text(log(f"production CCP TLS API reader and scoped collector completed; PodResources mode={MODE}; synthetic CPU sources only"))
        write(group / "rejected-pins.json", {k: 2 for k in review.NEGATIVE})
    write(root / "manifest.json", {"schema_version": "sre.ccp-controller-transfer-fixture/v2",
         "sre_sha": SHA, "sre_tree": TREE, "ccp_sha": CCP_SHA, "ccp_tree": CCP_TREE,
         "go_version": "go version go1.27.4 linux/amd64", "ready_endpoint_counts": [2, 0, 2],
         "podresources_mode": MODE, "production_ccp_grpc_client": False,
         "synthetic_grpc_server": False, "synthetic_in_process_reader": True,
         "lab_binary_sha256": {k: "e"*64 for k in review.LAB_BINARIES},
         **{k: "f"*64 for k in review.BINARY_DIGESTS},
         **{k: True for k in review.TRUE_FLAGS}, **{k: False for k in review.FALSE_FLAGS}, "files": {}})
    repin(root)
    return root


@pytest.fixture
def commands(proof, monkeypatch):
    calls = []
    def run(argv, work):
        cap = Path(argv[argv.index("--capture")+1] if argv[1] == "replay-service-endpoints" else argv[2])
        phase = cap.parent.name
        assert cap.is_relative_to(work) and not cap.is_relative_to(proof)
        assert cap.read_bytes() == (proof / phase / "capture.json").read_bytes()
        if argv[1] == "replay-service-endpoints":
            assert argv[argv.index("--sha256")+1] == review.sha(cap.read_bytes())
            name = "replay.json"
        elif "--ccp-gpu-capture" in argv:
            gpu = Path(argv[argv.index("--ccp-gpu-capture")+1])
            assert gpu.read_bytes() == (proof / phase / "ccp.json").read_bytes()
            assert argv[argv.index("--gpu-producer-sha")+1] == CCP_SHA
            assert argv[argv.index("--gpu-sha256")+1] == review.sha(gpu.read_bytes())
            name = "joint-rca.json"
        else:
            name = "baseline-rca.json"
        calls.append((phase, name))
        return (proof / phase / name).read_bytes()
    def reject(argv, work):
        assert sum(argv[argv.index(k)+1] == v for k, v in review.NEGATIVE.items()) == 1
        calls.append(("negative", "rejected"))
    monkeypatch.setattr(review, "run", run)
    monkeypatch.setattr(review, "reject_cli", reject)
    return calls


def check(proof, *, mode=MODE, pin=None, tree=CCP_TREE):
    return review.verify(proof, pin or review.sha((proof / "manifest.json").read_bytes()), SHA, TREE,
                         CCP_SHA, tree, Path(sys.executable), Path(sys.executable), mode)


def test_review_recomputes_all_outputs_and_refuses_authority_claims(proof, commands):
    result = check(proof)
    assert result["files_checked"] == 42 and result["ready_endpoint_counts"] == [2, 0, 2]
    assert result["identical_cli_outputs"] == 9 and result["rejected_pin_cases"] == 12 and len(commands) == 21
    assert result["status"] == "STRUCTURALLY_LINKED" and result["podresources_mode"] == MODE
    assert all(result[k] is False for k in ("reported_production_ccp_grpc_client",
        "grpc_transport_independently_verified", "genuine_kubelet_verified", "source_authenticated", "production_eligible"))


def test_strict_default_rejects_explicit_in_process_proof_before_any_cli(proof, commands):
    with pytest.raises(ValueError, match="mode contract"):
        check(proof, mode="unix-grpc")
    assert not commands


def test_relabelled_manifest_cannot_pass_strict(proof, commands):
    mutate(proof, "manifest.json", lambda m: m.update(podresources_mode="unix-grpc",
        production_ccp_grpc_client=True, synthetic_grpc_server=True, synthetic_in_process_reader=False))
    with pytest.raises(ValueError, match="producer log"):
        check(proof, mode="unix-grpc")
    assert not commands


def test_strict_labelled_synthetic_data_is_still_not_attestation(proof, commands):
    mutate(proof, "manifest.json", lambda m: m.update(podresources_mode="unix-grpc",
        production_ccp_grpc_client=True, synthetic_grpc_server=True, synthetic_in_process_reader=False))
    for name in ("conflict.log", *(f"{p}/producer.log" for p in review.PHASES)):
        path = proof / name
        path.write_text(path.read_text().replace(MODE, "unix-grpc"))
    repin(proof)
    result = check(proof, mode="unix-grpc")
    assert result["reported_production_ccp_grpc_client"] is True
    assert result["grpc_transport_independently_verified"] is False and result["production_eligible"] is False


@pytest.mark.parametrize("name,change,error", [
    ("manifest.json", lambda d: d.update(schema_version="sre.ccp-controller-transfer-fixture/v1"), "manifest contract"),
    ("manifest.json", lambda d: d.update(physical_gpu_mapping_verified=True), "manifest contract"),
    ("manifest.json", lambda d: d.update(production_ccp_grpc_client=True), "mode contract"),
    ("manifest.json", lambda d: d["lab_binary_sha256"].update(SRE_ETCD_BIN="bad"), "binary metadata"),
    ("conflict-action.json", lambda d: d.update(completed_at=clock(48)), "conflict patch window"),
    ("node-after-conflict.json", lambda d: d["metadata"].update(resourceVersion="1"), "Node conflict"),
    ("ccp-rbac.json", lambda d: d.update(node_patch=200), "RBAC"),
    ("before/api-reads.json", lambda d: d[1].update(uri="/api/v1/pods"), "API audit scope"),
    ("before/api-reads.json", lambda d: d[1].update(completed_at=clock(2, 1)), "observation/audit window"),
    ("before/api-reads.json", lambda d: d[2].update(received_at=clock(5)), "observation/audit window"),
    ("before/ccp.json", lambda d: d["observation"]["references"]["Snapshot"].update(StartedAt=clock(4, 21)), "observation/audit window"),
    ("before/ccp.json", lambda d: d["observation"]["references"]["Pods"][0].update(ResourceVersion="200"), "CCP Pod/Node revision"),
    ("before/ccp.json", lambda d: d.update(local_host_attested=True), "CCP archive contract"),
    ("before/rejected-pins.json", lambda d: d.update({"--gpu-sha256": 0}), "producer negative"),
    ("during/admin-pods.json", lambda d: d["items"][0]["metadata"].update(uid="recreated"), "Pod identity across phases"),
    ("before/joint-rca.json", lambda d: d["ccp_gpu_context"].update(execution_authorized=True), "joint RCA"),
])
def test_repinned_semantic_changes_are_rejected(proof, commands, name, change, error):
    mutate(proof, name, change)
    with pytest.raises(ValueError, match=error):
        check(proof)


@pytest.mark.parametrize("case", ["pin", "tree", "extra", "missing", "symlink", "duplicate", "digest", "size"])
def test_fixed_inventory(proof, commands, tmp_path, monkeypatch, case):
    opts = {}
    path = proof / "before/replay.json"
    if case == "pin":
        opts["pin"] = "0"*64
    elif case == "tree":
        opts["tree"] = "0"*40
    elif case == "extra":
        (proof / "extra").write_text("x")
    elif case == "missing":
        path.unlink()
    elif case == "symlink":
        other = tmp_path / "outside"
        other.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(other)
    elif case == "duplicate":
        p = proof / "manifest.json"
        p.write_bytes(p.read_bytes().replace(b'"sre_sha":', b'"sre_sha":"duplicate","sre_sha":'))
    elif case == "digest":
        path.write_text("{}")
    else:
        monkeypatch.setattr(review, "MAX_PROOF_BYTES", 10)
    with pytest.raises((ValueError, OSError)):
        check(proof, **opts)
    assert not commands


def test_negative_cli_must_actually_reject(proof, commands, monkeypatch):
    def fail(*args):
        raise ValueError("incorrect pin was not rejected")
    monkeypatch.setattr(review, "reject_cli", fail)
    with pytest.raises(ValueError, match="incorrect pin"):
        check(proof)
