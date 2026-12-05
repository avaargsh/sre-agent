"""Exercise the native seven-field Go prediction contract at the replay gate."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "demo/go-endpoint/check_replay.py"


@pytest.mark.parametrize("fault", [None, "zero", "projection_only", "extra", "missing_source", "wrong_count"])
def test_native_prediction_contract(tmp_path, fault):
    archive = tmp_path / "capture.json"
    archive.write_bytes(b"synthetic archived capture")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    pin = tmp_path / "capture.sha256"
    pin.write_text(digest + "\n", encoding="ascii")
    count = 0 if fault == "zero" else 2
    classification = "READY_ENDPOINTS_OBSERVED" if count else "NO_READY_ENDPOINTS_OBSERVED"
    receipt = {"schema_version": "sre.service-endpoints-replay/v1", "status": "REPLAYED",
               "archive_sha256": digest, "classification": classification, "ready_endpoints": count,
               "source_authenticated": False, "causality_verified": False, "execution_authorized": False}
    # Structural stand-in for endpointoracle.Prediction, not an Oracle verdict.
    prediction = {"schema_version": "sre.endpoint-observation/v1", "classification": classification,
                  "ready_endpoints": count, "service": {}, "endpoint_slices": {},
                  "list_resource_version": "123", "expected_selector": {"app": "checkout-api"}}
    if fault == "projection_only":
        prediction = {k: prediction[k] for k in ("schema_version", "classification", "ready_endpoints")}
    elif fault == "extra":
        prediction["unexpected"] = True
    elif fault == "missing_source":
        del prediction["service"]
    elif fault == "wrong_count":
        prediction["ready_endpoints"] = 1
    paths = [tmp_path / "receipt.json", tmp_path / "prediction.json"]
    for path, body in zip(paths, (receipt, prediction)):
        path.write_text(json.dumps(body), encoding="utf-8")
    result = subprocess.run([sys.executable, "-O", str(SCRIPT), "verify", str(archive), str(pin),
                             *map(str, paths)], capture_output=True, text=True, timeout=5)
    if fault in (None, "zero"):
        assert result.returncode == 0, result.stderr
        assert result.stdout.startswith("PASS:")
    else:
        assert result.returncode == 3, result.stdout + result.stderr
        assert not result.stdout
