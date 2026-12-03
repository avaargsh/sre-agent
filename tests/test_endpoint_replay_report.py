"""The subprocess boundary is stubbed here; real native replay has a separate smoke gate."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from agentic_aiops.cli import main
from agentic_aiops.demo_endpoint import export_demo_fixture
from agentic_aiops import endpoint_replay_report as replay

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def inputs(tmp_path):
    capture = tmp_path / "capture.json"
    raw = (ROOT / "cmd/sre-agent/testdata/synthetic-endpoint-replay/readiness.json").read_bytes()
    capture.write_bytes(raw)
    binary = tmp_path / "sre-agent"
    binary.write_text("#!/bin/sh\nexit 1\n")
    binary.chmod(0o700)
    pin = hashlib.sha256(raw).hexdigest()
    baseline = dict(native_cli=binary, sha256=pin, namespace="demo", service="checkout",
                    uid="demo-service", expected_target_port=8080, expected_selector="app=checkout")
    receipt = {"schema_version": "sre.service-endpoints-replay/v1", "status": "REPLAYED",
               "archive_sha256": pin, "classification": "NO_READY_ENDPOINTS_OBSERVED",
               "ready_endpoints": 0, "source_authenticated": False,
               "causality_verified": False, "execution_authorized": False}
    return capture, raw, baseline, receipt


def stub(monkeypatch, inputs, *, receipt_bytes=None, code=0, change_original=False, change_copy=False):
    capture, raw, baseline, receipt = inputs
    calls = []
    def process(argv, **kwargs):
        calls.append(argv)
        assert argv[0] == str(baseline["native_cli"])
        assert argv[1] == "replay-service-endpoints"
        frozen = Path(argv[2].split("=", 1)[1])
        assert frozen != capture and frozen.read_bytes() == raw
        assert argv[3:] == [f"--sha256={baseline['sha256']}", "--namespace=demo",
                            "--service=checkout", "--uid=demo-service",
                            "--expected-target-port=8080", "--expected-selector=app=checkout"]
        assert "input" not in kwargs and kwargs["stdin"] == subprocess.DEVNULL
        assert set(kwargs["env"]) == {"PATH", "LANG"}
        assert kwargs["timeout"] == replay.REPLAY_TIMEOUT_SECONDS
        if change_original:
            capture.write_bytes(b"new unrelated original")
        if change_copy:
            frozen.write_bytes(raw + b" ")
        return subprocess.CompletedProcess(argv, code, receipt_bytes if receipt_bytes is not None else json.dumps(receipt).encode())
    monkeypatch.setattr(replay.subprocess, "run", process)
    return calls


def test_binding_and_original_path_replacement(inputs, monkeypatch):
    capture, raw, baseline, receipt = inputs
    calls = stub(monkeypatch, inputs, change_original=True)
    report = replay.replay_endpoint_rca(capture, **baseline)
    assert len(calls) == 1
    assert report["endpoint_observation"]["capture_sha256"] == baseline["sha256"]
    assert report["native_replay"]["receipt"] == receipt
    assert report["native_replay"]["observation_recomputed"] is True
    assert report["independently_verified"] is report["execution_authorized"] is False
    assert all(x["supplied_status"] == "unverified" and x["references_resolved"] for x in report["hypotheses"])
    assert capture.read_bytes() != raw
    assert not Path(calls[0][2].split("=", 1)[1]).exists()


@pytest.mark.parametrize("change", ["bad_pin", "wrong_target", "relative_binary", "not_executable"])
def test_invalid_operator_inputs_fail_before_native_execution(inputs, monkeypatch, change):
    capture, _, baseline, _ = inputs
    calls = stub(monkeypatch, inputs)
    updated = baseline.copy()
    if change == "bad_pin":
        updated["sha256"] = "0" * 64
    elif change == "wrong_target":
        updated["uid"] = "wrong"
    elif change == "relative_binary":
        updated["native_cli"] = Path("sre-agent")
    else:
        updated["native_cli"].chmod(0o600)
    with pytest.raises(ValueError):
        replay.replay_endpoint_rca(capture, **updated)
    assert not calls


@pytest.mark.parametrize("field,value", [
    ("archive_sha256", "0" * 64), ("classification", "READY_ENDPOINTS_OBSERVED"),
    ("ready_endpoints", False), ("ready_endpoints", 0.0), ("ready_endpoints", 9),
    ("source_authenticated", True), ("causality_verified", 0), ("execution_authorized", True),
    ("status", "UNKNOWN"), ("schema_version", "other"), ("extra", "private-marker"),
])
def test_receipt_must_exactly_match_recomputed_contract(inputs, monkeypatch, field, value):
    capture, _, baseline, receipt = inputs
    receipt[field] = value
    stub(monkeypatch, inputs)
    with pytest.raises(ValueError):
        replay.replay_endpoint_rca(capture, **baseline)


@pytest.mark.parametrize("fault", ["duplicate", "oversize", "empty", "trailing", "failed", "mutated_copy", "timeout"])
def test_bad_native_process_or_receipt_fails_closed(inputs, monkeypatch, fault):
    capture, _, baseline, receipt = inputs
    if fault == "timeout":
        def timeout(*args, **kwargs):
            raise subprocess.TimeoutExpired("native replay", 15)
        monkeypatch.setattr(replay.subprocess, "run", timeout)
        with pytest.raises(subprocess.TimeoutExpired):
            replay.replay_endpoint_rca(capture, **baseline)
        return
    raw = json.dumps(receipt).encode()
    output = {
        "duplicate": b'{"status":"REPLAYED",' + raw[1:],
        "oversize": b" " * 4097, "empty": b"", "trailing": raw + b" {}",
    }.get(fault, raw)
    stub(monkeypatch, inputs, receipt_bytes=output, code=3 if fault == "failed" else 0,
         change_copy=fault == "mutated_copy")
    with pytest.raises(ValueError):
        replay.replay_endpoint_rca(capture, **baseline)


def cli_args(inputs, *extra):
    capture, _, baseline, _ = inputs
    args = ["agentic-aiops", "replay-endpoint-rca", str(capture)]
    for key, value in baseline.items():
        args += ["--" + key.replace("_", "-"), str(value)]
    return args + list(extra)


@pytest.mark.parametrize("fmt", ["markdown", "json"])
def test_cli_outputs_read_only_report_with_unverified_topology(inputs, monkeypatch, capsys, tmp_path, fmt):
    topology = tmp_path / "topology.json"
    topology.write_text(json.dumps(export_demo_fixture("readiness")["topology"]))
    stub(monkeypatch, inputs)
    monkeypatch.setattr(sys, "argv", cli_args(inputs, "--format", fmt, "--topology-snapshot", str(topology)))
    main()
    out = capsys.readouterr()
    assert not out.err
    if fmt == "markdown":
        assert "Native observation replay:** REPLAYED" in out.out
        assert "Root cause:** UNKNOWN" in out.out
        assert "reported_not_ready" in out.out
        assert "No collection or remediation action is authorized" in out.out
    else:
        report = json.loads(out.out)
        assert report["native_replay"]["root_cause_verified"] is False
        assert report["topology_context"]["independently_verified"] is False
        assert report["topology_context"]["readiness_assessment"]["observations"][0]["status"] == "reported_not_ready"


def test_cli_failure_has_no_report_or_raw_diagnostics(inputs, monkeypatch, capsys):
    stub(monkeypatch, inputs, receipt_bytes=b'private-marker', code=3)
    monkeypatch.setattr(sys, "argv", cli_args(inputs))
    with pytest.raises(SystemExit) as exc:
        main()
    out = capsys.readouterr()
    assert exc.value.code == 2 and not out.out
    assert "UNKNOWN" in out.err and "private-marker" not in out.err
