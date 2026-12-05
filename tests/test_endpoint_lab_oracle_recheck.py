"""Downloaded independent evidence, not a real Kind run."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

DEMO = Path(__file__).resolve().parents[1] / "demo/go-endpoint"
sys.path.insert(0, str(DEMO))
import verify_lab_oracle as gate
import incident_manifest
import readiness_witness
sys.path.remove(str(DEMO))
from test_endpoint_lab_rca import synthetic_capture, make_manifest

def encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()

@pytest.mark.parametrize("raw,want", [(b"200\n200\n200\n", [200]*3),
    (b"0\n503\n0\n", [0,503,0])])
def test_exact_phase_probes(raw, want):
    assert gate.probe_codes(raw, 3, 3) == want

@pytest.mark.parametrize("raw", [b"", b"200\n200\n", b"200\n200\n200", b"200\n200\n200\n200\n",
    b"200\nfalse\n200\n", b"200\n000\n200\n", b"200\n99\n200\n", b"200\n600\n200\n",
    b"200\r\n200\r\n200\r\n", b"200\n+200\n200\n"])
def test_reject_invalid_probe_records(raw):
    with pytest.raises(ValueError):
        gate.probe_codes(raw, 3, 3)

def witness(folder):
    for phase in gate.PHASES:
        ready = phase != "during"
        probe = {"exec": {"command": readiness_witness.PROBE}}
        spec = {"containers": [{"name": "checkout", "readinessProbe": probe}]}
        deployment = {"kind": "Deployment", "apiVersion": "apps/v1",
                      "metadata": {"namespace": "golden-demo", "name": "checkout-api",
                                   "uid": "deploy", "resourceVersion": "12", "generation": 3},
                      "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "checkout-api"}},
                               "template": {"spec": spec}},
                      "status": {"replicas": 2, "updatedReplicas": 2, "observedGeneration": 3,
                                 "readyReplicas": 2 if ready else 0, "availableReplicas": 2 if ready else 0}}
        pods = {"kind": "PodList", "apiVersion": "v1", "metadata": {"resourceVersion": "31"}, "items": []}
        for i in (1,2):
            pods["items"].append({"metadata": {"namespace":"golden-demo", "name":f"checkout-{i}", "uid":f"pod-{i}",
                        "labels":{"app":"checkout-api"}, "ownerReferences":[{"kind":"ReplicaSet", "uid":"rs", "controller":True}]},
                "spec": spec, "status": {"phase":"Running", "conditions":[{"type":"Ready", "status":"True" if ready else "False"}],
                "containerStatuses":[{"name":"checkout", "containerID":f"container-{i}", "ready":ready,
                "restartCount":0, "state":{"running":{}}}]}})
        (folder / f"{phase}-deployment.json").write_bytes(encode(deployment))
        (folder / f"{phase}-pods.json").write_bytes(encode(pods))
        (folder / f"{phase}-health.txt").write_text(f"checkout-1 200 {int(not ready)}\ncheckout-2 200 {int(not ready)}\n")

@pytest.fixture(scope="module")
def native():
    path = os.environ.get("SRE_ENDPOINT_ORACLE_NATIVE")
    if not path:
        pytest.skip("requires exact built native Go CLI")
    return Path(path).resolve(strict=True)

def run_native(native, *args):
    result = subprocess.run([str(native), *map(str,args)], capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr
    return result.stdout

@pytest.fixture
def proof(tmp_path, native):
    root = tmp_path / "proof"
    for case, names in (
        ("control", incident_manifest.COMMON + incident_manifest.PREFLIGHT),
        ("no-ready", incident_manifest.COMMON + incident_manifest.FAULT + incident_manifest.FAULT_PREFLIGHT),
        ("readiness", incident_manifest.COMMON + incident_manifest.PREFLIGHT +
         incident_manifest.FAULT_PREFLIGHT + incident_manifest.READINESS)):
        folder = root / case
        folder.mkdir(parents=True)
        for name in names:
            (folder / name).write_text("synthetic placeholder\n")
        capture = synthetic_capture(case)
        service = base64.b64decode(capture["service_before_raw"])
        during = base64.b64decode(capture["endpoint_slices_raw"])
        healthy = json.loads(during)
        if not healthy["items"]:
            healthy = json.loads(base64.b64decode(synthetic_capture("control")["endpoint_slices_raw"]))
        for item in healthy["items"]:
            for ep in item["endpoints"]:
                ep["conditions"]["ready"] = True
        healthy = encode(healthy)
        (folder / "observer-capture.json").write_bytes(encode(capture))
        (folder / "observer-capture.sha256").write_text(hashlib.sha256(encode(capture)).hexdigest() + "\n")
        for name,key in (("observed-service.json","service_before_raw"),("observed-endpointslices.json","endpoint_slices_raw"),("observed-service-after.json","service_after_raw")):
            (folder / name).write_bytes(base64.b64decode(capture[key]))
        (folder / "observer-report.json").write_bytes(encode(capture["report"]))
        (folder / "observer-replay.json").write_bytes(run_native(native, "replay-service-endpoints",
            "--capture", folder/"observer-capture.json", "--sha256", hashlib.sha256(encode(capture)).hexdigest(),
            "--namespace", "golden-demo", "--service","checkout-api", "--uid","synthetic-service",
            "--expected-target-port","8080","--expected-selector","app=checkout-api"))
        for phase in gate.PHASES:
            (folder / f"{phase}-service.json").write_bytes(service)
            (folder / f"{phase}-endpointslices.json").write_bytes(during if phase=="during" else healthy)
            (folder / f"{phase}-probes.txt").write_bytes(b"0\n503\n0\n" if phase=="during" and case!="control" else b"200\n200\n200\n")
        if case!="control":
            (folder / "convergence-probes.txt").write_bytes(b"200\n0\n503\n0\n")
        if case=="no-ready":
            (folder / "zero-pods.json").write_bytes(encode({"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"123"},"items":[]}))
        elif case=="readiness":
            witness(folder)
        (folder / "prediction.json").write_bytes(run_native(native, "diagnose-endpoints",
            "--observed-service",folder/"observed-service.json","--observed-endpointslices",folder/"observed-endpointslices.json",
            "--expected-target-port","8080","--expected-selector","app=checkout-api"))
        # Independently assemble the same episode format as run-kind.sh.
        def snap(raw):
            return {"response_sha256":hashlib.sha256(raw).hexdigest(), "raw_response_base64":base64.b64encode(raw).decode()}
        ids={"control":"endpoint-control-001","no-ready":"endpoint-fault-001","readiness":"endpoint-readiness-001"}
        episode = {"schema_version":"sre.endpoint-oracle/v1","episode_id":ids[case],
                   "scenario":"NO_FAULT" if case=="control" else "NO_READY_ENDPOINTS",
                   "namespace":"golden-demo","service":"checkout-api","service_uid":"synthetic-service",
                   "expected_target_port":8080,"expected_selector":{"app":"checkout-api"}}
        for phase in ("before","during","after"):
            episode[phase]={"service":snap((folder/f"{phase}-service.json").read_bytes()),
                            "endpoint_slices":snap((folder/f"{phase}-endpointslices.json").read_bytes()),
                            "probes":[int(n) for n in (folder/f"{phase}-probes.txt").read_text().splitlines()]}
        (folder/"episode.json").write_bytes(encode(episode))
        (folder/"evaluation.json").write_bytes(run_native(native,"evaluate-endpoints","--episode",folder/"episode.json","--prediction",folder/"prediction.json"))
    make_manifest(root)
    return root

def invoke(proof,native):
    return subprocess.run([sys.executable,"-O",str(DEMO/"verify_lab_oracle.py"),
                           "--proof",str(proof),"--native-cli",str(native)],capture_output=True,timeout=45)

def test_native_downloaded_oracle_roundtrip(proof,native):
    result=invoke(proof,native)
    assert result.returncode==0,result.stderr
    receipt=json.loads(result.stdout)
    assert receipt["status"]=="REPLAYED"
    assert receipt["manifest_sha256"]==hashlib.sha256((proof/"incident-manifest.json").read_bytes()).hexdigest()
    assert [c["verdict"] for c in receipt["cases"]]==["CORRECT_CONTROL","MATCHED_INJECTED_OUTAGE","MATCHED_INJECTED_OUTAGE"]
    assert all(receipt[k] is False for k in ("source_authenticated","production_causality_verified","recovery_verified","execution_authorized","production_eligible"))

@pytest.mark.parametrize("fault",["false-recovery","repinned-episode","repinned-evaluation","repinned-observer","zero-pods","readiness","convergence","native-invalid"])
def test_reject_repinned_false_claim(proof,native,fault):
    folder=proof/"readiness"
    if fault=="false-recovery":
        (folder/"after-probes.txt").write_bytes(b"0\n0\n0\n")
    elif fault=="repinned-episode":
        p=folder/"episode.json"; data=json.loads(p.read_bytes()); data["episode_id"]="forged"; p.write_bytes(encode(data))
    elif fault=="repinned-evaluation":
        p=folder/"evaluation.json"; data=json.loads(p.read_bytes()); data["production_causality_verified"]=True; p.write_bytes(encode(data))
    elif fault=="repinned-observer":
        (folder/"observed-endpointslices.json").write_bytes(b"{}")
    elif fault=="zero-pods":
        (proof/"no-ready/zero-pods.json").write_bytes(encode({"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"123"},"items":[{}]}))
    elif fault=="readiness":
        (folder/"during-health.txt").write_bytes(b"checkout-1 200 0\ncheckout-2 200 1\n")
    elif fault=="convergence":
        (folder/"convergence-probes.txt").write_bytes(b"0\n0\n200\n")
    else:
        # Repack episode AND raw probe files consistently with an invalid recovery.
        (folder/"after-probes.txt").write_bytes(b"0\n0\n0\n")
        p=folder/"episode.json"; data=json.loads(p.read_bytes()); data["after"]["probes"]=[0,0,0]; p.write_bytes(encode(data))
    make_manifest(proof)
    result=invoke(proof,native)
    assert result.returncode==3 and not result.stdout
    assert result.stderr.startswith(b"UNKNOWN:")

def test_render_gate_with_native_and_installed_cli(proof, native, tmp_path):
    cli = os.environ.get("SRE_ENDPOINT_ORACLE_RCA_CLI")
    if not cli:
        pytest.skip("requires installed RCA wheel")
    out = tmp_path / "reports"
    command = [sys.executable, "-O", str(DEMO/"render_lab_rca.py"),
               "--proof", str(proof), "--out", str(out), "--cli", cli,
               "--native-cli", str(native), "--recheck-oracle"]
    result = subprocess.run(command, capture_output=True, timeout=45)
    assert result.returncode == 0, result.stderr
    receipt=json.loads((out/"rca-receipt.json").read_bytes())
    oracle_raw=(out/"oracle-recheck.json").read_bytes()
    assert receipt["oracle_recheck_sha256"] == hashlib.sha256(oracle_raw).hexdigest()
    assert receipt["manifest_sha256"] == json.loads(oracle_raw)["manifest_sha256"]
    assert len(list(out.iterdir())) == 8
    # Independently repin bad recovery. Existing source-only RCA would still
    # render; required Oracle gate must refuse any partial report.
    (proof/"readiness/after-probes.txt").write_bytes(b"0\n0\n0\n")
    make_manifest(proof)
    denied=tmp_path/"denied"
    command[command.index("--out")+1]=str(denied)
    result=subprocess.run(command,capture_output=True,timeout=45)
    assert result.returncode==3 and not result.stdout and not denied.exists()


@pytest.mark.skipif(os.environ.get("SRE_LOCAL_KIND_REPLAY") != "1",
                    reason="optional real native/wheel local Endpoint replay (synthetic Kubernetes snapshots)")
def test_local_kind_review_transferred_endpoint(proof, native, tmp_path):
    """Exercise the actual reviewer entrypoint with a full synthetic Event + Oracle proof."""
    import shutil
    from test_endpoint_event_witness import event, raw_list
    import event_witness
    repo = DEMO.parents[1]
    scripts = repo / "scripts"
    sys.path.insert(0, str(scripts))
    try:
        import local_kind_gate as local
    finally:
        sys.path.pop(0)
    sha, tree = local.git(repo, "rev-parse", "HEAD"), local.git(repo, "rev-parse", "HEAD^{tree}")
    source = local.revision(sha, tree)
    events = proof / "readiness-events"
    events.mkdir()
    for phase in ("before", "during"):
        directory = events / phase
        directory.mkdir()
        for i, n in enumerate((1, 2)):
            row = event(uid=f"event-{n}", pod=f"checkout-{n}", count=1 if phase == "before" else 2)
            raw = raw_list([row], "100" if phase == "before" else "200")
            for suffix in ("raw.json", "admin.json"):
                (directory / f"pod-{i}.{suffix}").write_bytes(raw)
            report = event_witness.native_report(native, raw, f"checkout-{n}", f"pod-{n}")
            (directory / f"pod-{i}.report.json").write_bytes(report)
    receipt = event_witness.review(proof / "readiness", events, native)
    (events / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    transfer = tmp_path / "transferred"
    transfer.mkdir()
    shutil.copytree(proof, transfer / "proof")
    report = {"schema_version": local.CAPTURE_SCHEMA, "case": "endpoint", "source": source,
              "status": "CAPTURED", "artifacts": local.inventory(transfer / "proof"),
              "hosted_ci_verified": False, "source_authenticated": False,
              "production_eligible": False}
    local.publish_report(transfer / "capture.json", report)
    pin = hashlib.sha256((transfer / "capture.json").read_bytes()).hexdigest()
    out = tmp_path / "review"
    result = local.review("endpoint", sha, tree, transfer, pin, out)
    assert result["status"] == "LOCALLY_REPLAYED"
    assert result["production_eligible"] is False
    assert result["hosted_ci_verified"] is False
    assert (out / "rca/rca-receipt.json").is_file()
    assert (out / "endpoint-event-review.json").read_bytes() == (events / "receipt.json").read_bytes()
    assert local.inventory(transfer / "proof") == report["artifacts"]
