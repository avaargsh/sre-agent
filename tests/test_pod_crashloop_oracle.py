"""Synthetic inputs for the independent disposable-lab evidence verifier."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "demo/go-observe/pod-crashloop-oracle.py"
SPEC = importlib.util.spec_from_file_location("crashloop_oracle", SCRIPT)
oracle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(oracle)

UID = "11111111-2222-3333-4444-555555555555"
SHA = "a" * 40


def write(path, value):
    path.write_text(json.dumps(value) + "\n")


def pod(phase):
    restarts = {"before": 0, "during": 2, "after": 3}[phase]
    running = {"running": {"startedAt": "2026-01-01T00:00:00Z"}}
    failed = phase == "during"
    app = {"name": "app", "ready": not failed, "restartCount": restarts,
           "state": {"waiting": {"reason": "CrashLoopBackOff"}} if failed else running,
           "containerID": "containerd://app-" + phase,
           "lastState": {"terminated": {"exitCode": 42, "reason": "Error"}} if restarts else {}}
    witness = {"name": "witness", "ready": True, "restartCount": 0,
               "containerID": "containerd://stable", "state": running, "lastState": {}}
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"namespace": oracle.NAMESPACE, "name": oracle.POD, "uid": UID,
                         "resourceVersion": str(100 + oracle.PHASES.index(phase))},
            "spec": {"restartPolicy": "Always", "containers": [{"name": "app"}, {"name": "witness"}]},
            "status": {"phase": "Running", "containerStatuses": [app, witness]}}


def events(phase):
    items = [] if phase == "before" else [{
        "metadata": {"uid": "backoff-event", "namespace": oracle.NAMESPACE},
        "involvedObject": {"apiVersion": "v1", "kind": "Pod", "namespace": oracle.NAMESPACE,
                           "name": oracle.POD, "uid": UID, "fieldPath": "spec.containers{app}"},
        "source": {"component": "kubelet"}, "type": "Warning", "reason": "BackOff",
        "message": "Back-off restarting failed container app in pod recoverable-crash",
        "count": 2,
    }]
    return {"apiVersion": "v1", "kind": "EventList", "metadata": {"resourceVersion": "200"}, "items": items}


def report(path, value, phase):
    failed = phase == "during"
    return {"schema_version": "sre.pod-diagnosis/v1", "target": oracle.target(UID),
            "resource_version": value["metadata"]["resourceVersion"],
            "raw_sha256": oracle.digest((path / "observer.json").read_bytes()),
            "source_authenticated": False,
            "assessment": {
                "status": "SIGNALS_PRESENT" if failed else "UNKNOWN",
                "reason": ("container status signals require independent investigation" if failed
                           else "no recognized failure signal; health and recovery remain unverified"),
                "findings": [{"container": "app", "code": "CrashLoopBackOff", "temporal_scope": "current"}] if failed else [],
                "root_cause_verified": False, "recovery_verified": False,
            }}


def bind_pod(path, value, phase):
    for name in ("admin-before.json", "observer.json", "admin-after.json"):
        write(path / name, value)
    write(path / "report.json", report(path, value, phase))


@pytest.fixture
def proof(tmp_path):
    for phase in oracle.PHASES:
        path = tmp_path / phase
        path.mkdir()
        bind_pod(path, pod(phase), phase)
        write(path / "events.json", events(phase))
        (path / "probe.txt").write_text("sentinel=present\nprobe=unreachable\n" if phase == "during"
                                       else "sentinel=absent\nprobe=ok\n")
    return tmp_path


def test_independent_phase_observations(proof):
    rows = oracle.collect_observations(proof, UID)
    assert [rows[p]["app_restart_count"] for p in oracle.PHASES] == [0, 2, 3]
    assert rows["during"]["backoff_event_uids"] == ["backoff-event"]
    assert all(set(row["sha256"]) == set(oracle.FILES) for row in rows.values())


@pytest.mark.parametrize("problem", [
    "changed_uid", "different_admin", "equal_version", "stale_baseline", "no_restart",
    "wrong_exit", "not_waiting", "no_event", "wrong_event_container", "wrong_event_source",
    "event_wrong_uid", "event_pagination", "baseline_backoff", "witness_restart",
    "witness_replaced", "spec_changed", "app_not_replaced", "probe_wrong", "probe_transport_error", "after_unready",
    "after_restart_regression", "native_forgery", "tampered_digest", "wrong_finding",
    "duplicate_json", "alias", "extra_file", "missing_file",
])
def test_independent_oracle_fails_closed(proof, problem):
    path = proof / "during"
    current = pod("during")
    app, witness = current["status"]["containerStatuses"]
    if problem == "changed_uid":
        current["metadata"]["uid"] = "replacement"
    elif problem == "different_admin":
        write(path / "admin-before.json", pod("before"))
    elif problem == "equal_version":
        current["metadata"]["resourceVersion"] = pod("before")["metadata"]["resourceVersion"]
    elif problem == "stale_baseline":
        bind_pod(proof / "before", current, "during")
    elif problem == "no_restart":
        app["restartCount"] = 0
    elif problem == "wrong_exit":
        app["lastState"]["terminated"]["exitCode"] = 1
    elif problem == "not_waiting":
        app["state"] = {"running": {}}
    elif problem in {"no_event", "wrong_event_container", "wrong_event_source", "event_wrong_uid", "event_pagination", "baseline_backoff"}:
        value = events("during")
        if problem == "no_event":
            value["items"] = []
        elif problem == "wrong_event_container":
            value["items"][0]["involvedObject"]["fieldPath"] = "spec.containers{witness}"
        elif problem == "wrong_event_source":
            value["items"][0]["source"]["component"] = "operator"
        elif problem == "event_wrong_uid":
            value["items"][0]["involvedObject"]["uid"] = "replacement"
        elif problem == "event_pagination":
            value["metadata"]["continue"] = "next"
        elif problem == "baseline_backoff":
            path = proof / "before"
        write(path / "events.json", value)
    elif problem == "witness_restart":
        witness["restartCount"] = 1
    elif problem == "witness_replaced":
        witness["containerID"] = "containerd://replacement"
    elif problem == "spec_changed":
        current["spec"]["containers"][0]["image"] = "changed:latest"
    elif problem == "app_not_replaced":
        value = pod("after")
        value["status"]["containerStatuses"][0]["containerID"] = "containerd://app-before"
        bind_pod(proof / "after", value, "after")
    elif problem == "probe_wrong":
        (path / "probe.txt").write_text("sentinel=present\nprobe=ok\n")
    elif problem == "probe_transport_error":
        (path / "probe.txt").write_text("error: kubectl exec failed\n")
    elif problem == "after_unready":
        value = pod("after")
        value["status"]["containerStatuses"][0]["ready"] = False
        bind_pod(proof / "after", value, "after")
    elif problem == "after_restart_regression":
        value = pod("after")
        value["status"]["containerStatuses"][0]["restartCount"] = 1
        bind_pod(proof / "after", value, "after")
    elif problem in {"native_forgery", "tampered_digest", "wrong_finding"}:
        value = report(path, current, "during")
        if problem == "native_forgery":
            value["assessment"]["recovery_verified"] = True
        elif problem == "tampered_digest":
            value["raw_sha256"] = "f" * 64
        else:
            value["assessment"]["findings"][0]["container"] = "witness"
        write(path / "report.json", value)
    elif problem == "duplicate_json":
        (path / "observer.json").write_text('{"metadata":{},"metadata":{}}')
    elif problem == "alias":
        (path / "admin-after.json").unlink()
        (path / "admin-after.json").symlink_to(path / "observer.json")
    elif problem == "extra_file":
        (path / "token").write_text("not permitted")
    elif problem == "missing_file":
        (path / "probe.txt").unlink()
    else:
        raise AssertionError(problem)
    if current != pod("during"):
        bind_pod(proof / "during", current, "during")
    with pytest.raises((ValueError, KeyError, TypeError, OSError)):
        oracle.collect_observations(proof, UID)


def test_phase_cli_rejects_unknown_uid(proof):
    result = subprocess.run([sys.executable, str(SCRIPT), "phase", "--directory", str(proof / "during"),
                             "--phase", "during", "--uid", "replacement"], capture_output=True, timeout=10)
    assert result.returncode == 3 and not result.stdout and b"UNKNOWN" in result.stderr


def test_native_verification_and_receipt(proof):
    binary = os.environ.get("SRE_CRASHLOOP_TEST_NATIVE")
    if not binary:
        pytest.skip("set SRE_CRASHLOOP_TEST_NATIVE to a built native CLI for integration replay")
    result = oracle.review(proof, UID, SHA, Path(binary).resolve(strict=True))
    assert result["verdict"] == "MATCHED_CONTROLLED_CRASHLOOP_RECOVERY"
    assert result["native_reports_replayed"] is True
    assert result["source_authenticated"] is result["production_eligible"] is result["execution_authorized"] is False
    assert result["live_execution_authenticated"] is False
    write(proof / "receipt.json", result)
    assert oracle.review(proof, UID, SHA, Path(binary).resolve()) == result
    forged = copy.deepcopy(result)
    forged["production_eligible"] = True
    write(proof / "receipt.json", forged)
    with pytest.raises(ValueError, match="receipt mismatch"):
        oracle.review(proof, UID, SHA, Path(binary).resolve())
    (proof / "receipt.json").unlink()
    path = proof / "during/report.json"
    changed = json.loads(path.read_text())
    changed["assessment"]["reason"] = "invented diagnosis"
    write(path, changed)
    with pytest.raises(ValueError, match="native replay rejected"):
        oracle.review(proof, UID, SHA, Path(binary).resolve())


@pytest.mark.parametrize("restore_original", [True, False])
def test_native_replay_binds_captured_report_bytes(proof, monkeypatch, restore_original):
    """A later replacement must not verify a different receipt's bytes."""
    binary = os.environ.get("SRE_CRASHLOOP_TEST_NATIVE")
    if not binary:
        pytest.skip("set SRE_CRASHLOOP_TEST_NATIVE to a built native CLI for integration replay")
    path = proof / "during/report.json"
    valid = path.read_bytes()
    forged = json.loads(valid)
    forged["assessment"]["reason"] = "invented diagnosis"
    write(path, forged)
    invalid = path.read_bytes()
    if not restore_original:
        path.write_bytes(valid)
    raw = (proof / "during/observer.json").read_bytes()
    real_run = subprocess.run
    replaced = False

    def replace_during_replay(*args, **kwargs):
        nonlocal replaced
        if kwargs.get("input") != raw:
            return real_run(*args, **kwargs)
        replaced = True
        # Swap after the structural receipt was calculated, before native
        # verification. Restore the wrong original to defeat a final hash-only
        # recheck in the transient replacement case.
        path.write_bytes(valid if restore_original else invalid)
        try:
            return real_run(*args, **kwargs)
        finally:
            if restore_original:
                path.write_bytes(invalid)

    monkeypatch.setattr(oracle.subprocess, "run", replace_during_replay)
    with pytest.raises(ValueError, match="native replay rejected|evidence changed during replay"):
        oracle.review(proof, UID, SHA, Path(binary).resolve(strict=True))
    assert replaced
