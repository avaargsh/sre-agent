"""Downloaded-proof reporting tests. All constructed lab inputs are synthetic."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo/go-endpoint"
sys.path.insert(0, str(DEMO))
import incident_manifest
import render_lab_rca as lab
sys.path.remove(str(DEMO))


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def synthetic_capture(case):
    fixture = "scale-zero" if case == "no-ready" else "readiness"
    data = json.loads((ROOT / f"cmd/sre-agent/testdata/synthetic-endpoint-replay/{fixture}.json").read_bytes())
    report = data["report"]
    report["target"] = {"namespace": lab.NAMESPACE, "name": lab.SERVICE, "uid": "synthetic-service"}
    report["expected_selector"] = {"app": lab.SERVICE}
    report["classification"] = lab.CASES[case]
    report["ready_endpoints"] = int(case == "control")
    for i, (raw_key, sha_key) in enumerate((
        ("service_before_raw", "service_before_sha256"), ("endpoint_slices_raw", "endpoint_slices_sha256"),
        ("service_after_raw", "service_after_sha256"),
    )):
        item = json.loads(base64.b64decode(data[raw_key]))
        if i == 1:
            for endpoint_slice in item["items"]:
                endpoint_slice["metadata"]["namespace"] = lab.NAMESPACE
                endpoint_slice["metadata"]["labels"]["kubernetes.io/service-name"] = lab.SERVICE
                endpoint_slice["metadata"]["ownerReferences"][0].update(name=lab.SERVICE, uid="synthetic-service")
                endpoint_slice["endpoints"][0]["conditions"]["ready"] = case == "control"
            report["read_timeline"][i]["request_label_selector"] = f"kubernetes.io/service-name={lab.SERVICE}"
        else:
            item["metadata"].update(report["target"])
            item["spec"]["selector"] = {"app": lab.SERVICE}
        raw = encode(item)
        data[raw_key] = base64.b64encode(raw).decode()
        report[sha_key] = digest(raw)
        report["read_timeline"][i]["response_sha256"] = digest(raw)
    return data


def make_manifest(root):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        (root / "incident-manifest.json").write_bytes(incident_manifest.build(fd))
    finally:
        os.close(fd)


@pytest.fixture
def proof(tmp_path):
    root = tmp_path / "proof"
    for case, names in (
        ("control", incident_manifest.COMMON + incident_manifest.PREFLIGHT),
        ("no-ready", incident_manifest.COMMON + incident_manifest.FAULT + incident_manifest.FAULT_PREFLIGHT),
        ("readiness", incident_manifest.COMMON + incident_manifest.PREFLIGHT +
         incident_manifest.FAULT_PREFLIGHT + incident_manifest.READINESS),
    ):
        directory = root / case
        directory.mkdir(parents=True)
        for name in names:
            (directory / name).write_text("synthetic placeholder\n")
        data = synthetic_capture(case)
        capture = encode(data)
        report = data["report"]
        claim = {"schema_version": "sre.service-endpoints-replay/v1", "status": "REPLAYED",
                 "archive_sha256": digest(capture), "classification": report["classification"],
                 "ready_endpoints": report["ready_endpoints"], "source_authenticated": False,
                 "causality_verified": False, "execution_authorized": False}
        pred = {"schema_version": "sre.endpoint-observation/v1", "classification": claim["classification"],
                "ready_endpoints": claim["ready_endpoints"], "service": {}, "endpoint_slices": {},
                "list_resource_version": "25", "expected_selector": {"app": lab.SERVICE}}
        (directory / "observer-capture.json").write_bytes(capture)
        (directory / "observer-capture.sha256").write_text(digest(capture) + "\n")
        (directory / "observer-replay.json").write_bytes(encode(claim))
        (directory / "prediction.json").write_bytes(encode(pred))
        for phase in ("before", "during", "after"):
            (directory / f"{phase}-service.json").write_bytes(base64.b64decode(data["service_before_raw"]))
    make_manifest(root)
    return root


@pytest.fixture
def executables(tmp_path):
    # A real installed wheel and Go binary can be selected for the same
    # synthetic round-trip test. Normal unit runs use source CLI + a native
    # receipt stand-in; independent native replay is exercised by go-contracts.
    cli, native = os.environ.get("SRE_LAB_RCA_CLI"), os.environ.get("SRE_LAB_RCA_NATIVE")
    if cli and native:
        return Path(cli), Path(native)
    cli = tmp_path / "agentic-aiops"
    cli.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(ROOT / 'src')!r})\n"
                   "from agentic_aiops.cli import main\nmain()\n")
    native = tmp_path / "native"
    native.write_text(f"#!{sys.executable}\n" + """
import json, pathlib, sys
args = dict(item[2:].split('=', 1) for item in sys.argv[2:])
raw = pathlib.Path(args['capture']).read_bytes()
p = json.loads(raw)['report']
assert p['target']['uid'] == args['uid']
print(json.dumps({'schema_version':'sre.service-endpoints-replay/v1','status':'REPLAYED',
'archive_sha256':args['sha256'],'classification':p['classification'],'ready_endpoints':p['ready_endpoints'],
'source_authenticated':False,'causality_verified':False,'execution_authorized':False},
sort_keys=True,separators=(',',':')))
""")
    for path in (cli, native):
        path.chmod(0o700)
    return cli, native


def invoke(proof, out, executables):
    cli, native = executables
    return subprocess.run([sys.executable, "-O", str(DEMO / "render_lab_rca.py"),
                           "--proof", str(proof), "--out", str(out), "--cli", str(cli),
                           "--native-cli", str(native)], capture_output=True, timeout=40)


def test_complete_roundtrip(proof, tmp_path, executables):
    out = tmp_path / "rca"
    result = invoke(proof, out, executables)
    assert result.returncode == 0, result.stderr
    receipt = json.loads(result.stdout)
    assert receipt == json.loads((out / "rca-receipt.json").read_bytes())
    assert receipt["manifest_sha256"] == digest((proof / "incident-manifest.json").read_bytes())
    assert receipt["status"] == "REPLAYED"
    assert all(receipt[k] is False for k in ("source_authenticated", "causality_verified",
               "recovery_verified", "execution_authorized", "production_eligible"))
    assert [item["case"] for item in receipt["cases"]] == list(lab.CASES)
    assert [item["ready_endpoints"] for item in receipt["cases"]] == [1, 0, 0]
    for case in receipt["cases"]:
        report = (out / (case["case"] + ".json")).read_bytes()
        markdown = (out / (case["case"] + ".md")).read_bytes()
        assert digest(report) == case["report_sha256"]
        assert digest(markdown) == case["markdown_sha256"]
        assert case["archive_sha256"].encode() in markdown and b"UNKNOWN" in markdown
        assert json.loads(report)["native_replay"]["root_cause_verified"] is False
    assert invoke(proof, out, executables).returncode == 3  # never overwrite


@pytest.mark.parametrize("fault", ["tamper", "repinned-uid", "repinned-prediction",
                                    "repinned-receipt", "repinned-phase", "inside-proof"])
def test_reject_without_output(proof, tmp_path, executables, fault):
    out = tmp_path / "rca"
    third = proof / "readiness"
    if fault == "tamper":
        (third / "observer-capture.json").write_bytes(b"changed")
    elif fault == "inside-proof":
        out = proof / "rca"
    else:
        name = {"repinned-uid": "during-service.json", "repinned-phase": "after-service.json",
                "repinned-prediction": "prediction.json", "repinned-receipt": "observer-replay.json"}[fault]
        path = third / name
        payload = json.loads(path.read_bytes())
        if fault == "repinned-uid":
            payload["metadata"]["uid"] = "wrong-uid"
        elif fault == "repinned-phase":
            payload["metadata"]["namespace"] = "wrong"
        elif fault == "repinned-prediction":
            payload["ready_endpoints"] = 1
        else:
            payload["execution_authorized"] = True
        path.write_bytes(encode(payload))
        make_manifest(proof)
    result = invoke(proof, out, executables)
    assert result.returncode == 3 and not result.stdout and not out.exists()
    assert result.stderr.startswith(b"UNKNOWN:")
