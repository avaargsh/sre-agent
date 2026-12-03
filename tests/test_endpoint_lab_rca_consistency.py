"""A synthetic subprocess must not publish conflicting RCA observations."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

DEMO = Path(__file__).resolve().parents[1] / "demo/go-endpoint"
sys.path.insert(0, str(DEMO))
import incident_manifest
import render_lab_rca as lab
sys.path.remove(str(DEMO))


def write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize("fault", [None, "json_count", "json_boolean", "json_classification",
                                  "markdown_count", "markdown_classification", "markdown_duplicate"])
def test_report_observations_match_native_receipt(tmp_path, fault):
    proof = tmp_path / "proof"
    for case, extras in (("control", incident_manifest.PREFLIGHT),
                         ("no-ready", incident_manifest.FAULT + incident_manifest.FAULT_PREFLIGHT),
                         ("readiness", incident_manifest.PREFLIGHT + incident_manifest.FAULT_PREFLIGHT + incident_manifest.READINESS)):
        directory = proof / case
        directory.mkdir(parents=True)
        for name in incident_manifest.COMMON + extras:
            (directory / name).write_text("synthetic placeholder\n")
        capture = directory / "observer-capture.json"
        write(capture, {"case": case})
        pin = hashlib.sha256(capture.read_bytes()).hexdigest()
        (directory / "observer-capture.sha256").write_text(pin + "\n")
        count = int(case == "control")
        classification = lab.CASES[case]
        claim = {"schema_version": "sre.service-endpoints-replay/v1", "status": "REPLAYED",
                 "archive_sha256": pin, "classification": classification, "ready_endpoints": count,
                 "source_authenticated": False, "causality_verified": False, "execution_authorized": False}
        write(directory / "observer-replay.json", claim)
        write(directory / "prediction.json", {"schema_version": "sre.endpoint-observation/v1",
              "classification": classification, "ready_endpoints": count, "service": {},
              "endpoint_slices": {}, "list_resource_version": "123", "expected_selector": {"app": lab.SERVICE}})
        for phase in ("before", "during", "after"):
            write(directory / f"{phase}-service.json", {"kind": "Service", "apiVersion": "v1",
                  "metadata": {"namespace": lab.NAMESPACE, "name": lab.SERVICE, "uid": "synthetic"}})
    fd = os.open(proof, os.O_RDONLY | os.O_DIRECTORY)
    try:
        (proof / "incident-manifest.json").write_bytes(incident_manifest.build(fd))
    finally:
        os.close(fd)
    cli = tmp_path / "fake-cli"
    cli.write_text(f"#!{sys.executable}\nFAULT = {fault!r}\n" + '''import hashlib, json, pathlib, sys
capture = pathlib.Path(sys.argv[2])
case = json.loads(capture.read_bytes())["case"]
raw = capture.with_name("observer-replay.json").read_bytes()
claim = json.loads(raw)
pin = claim["archive_sha256"]
sha = hashlib.sha256(raw).hexdigest()
count, classification = claim["ready_endpoints"], claim["classification"]
fault = FAULT if case == "readiness" else None
flags = {"source_authenticated": False, "root_cause_verified": False, "execution_authorized": False}
if sys.argv[-1] == "json":
    observation = {**flags, "capture_sha256": pin, "reported_ready_endpoints": count,
                   "reported_classification": classification,
                   "target": {"namespace": "golden-demo", "name": "checkout-api", "uid": "synthetic"}}
    if fault == "json_count": observation["reported_ready_endpoints"] = 42
    if fault == "json_boolean": observation["reported_ready_endpoints"] = False
    if fault == "json_classification": observation["reported_classification"] = "READY_ENDPOINTS_OBSERVED"
    print(json.dumps({"schema_version": "rca-report/v1", "independently_verified": False,
                     "execution_authorized": False, "endpoint_observation": observation,
                     "native_replay": {**flags, "receipt": claim, "receipt_sha256": sha, "observation_recomputed": True}}))
else:
    if fault == "markdown_count": count = 42
    if fault == "markdown_classification": classification = "READY_ENDPOINTS_OBSERVED"
    print(f"**Root cause:** UNKNOWN\\n- Observation: {classification}\\n- Ready endpoints: {count}\\n{pin}\\n{sha}")
    if fault == "markdown_duplicate": print("- Ready endpoints: 42")
''', encoding="utf-8")
    cli.chmod(0o700)
    out = tmp_path / "rca"
    result = subprocess.run([sys.executable, "-O", str(DEMO / "render_lab_rca.py"), "--proof", str(proof),
                             "--out", str(out), "--cli", str(cli), "--native-cli", str(cli)],
                            capture_output=True, timeout=30)
    if fault is None:
        assert result.returncode == 0, result.stderr
        assert len(list(out.iterdir())) == 7
    else:
        assert result.returncode == 3, result.stdout + result.stderr
        assert not result.stdout and not out.exists()
