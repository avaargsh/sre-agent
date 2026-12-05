"""Synthetic schema tests; real scheduler execution is a separate lab."""
import importlib.util
import json
import os
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("scheduling", REPO / "demo/go-observe/pod-scheduling-oracle.py")
oracle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(oracle)


def write(path, data):
    path.write_text(json.dumps(data) + "\n")


def node():
    return {"apiVersion": "v1", "kind": "NodeList", "metadata": {},
            "items": [{"metadata": {"name": "fixture-worker", "uid": "node-uid"}, "spec": {},
                       "status": {"allocatable": {"cpu": "2"}, "conditions": [{"type": "Ready", "status": "True"}]}}]}


def pod(phase):
    name = "cpu-" + phase
    spec = {"schedulerName": "default-scheduler", "containers": [{"name": "app", "image": "busybox:1.36.1",
            "command": ["sh", "-c", "sleep 600"], "resources": {"requests": {"cpu": "100001" if phase == "during" else "10m"}}}]}
    status = {"phase": "Pending"}
    if phase == "during":
        status["conditions"] = [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable",
                                 "message": "0/1 nodes are available: 1 Insufficient cpu."}]
    else:
        spec["nodeName"] = "fixture-worker"
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"namespace": oracle.NS, "name": name,
            "uid": "uid-" + phase, "resourceVersion": "rv-" + phase}, "spec": spec, "status": status}


def events(phase):
    name = "cpu-" + phase
    item = {"metadata": {"uid": "event-" + phase, "namespace": oracle.NS},
            "involvedObject": {"apiVersion": "v1", "kind": "Pod", "namespace": oracle.NS, "name": name, "uid": "uid-" + phase},
            "reportingComponent": "default-scheduler", "reason": "FailedScheduling" if phase == "during" else "Scheduled",
            "type": "Warning" if phase == "during" else "Normal",
            "message": "0/1 nodes are available: 1 Insufficient cpu." if phase == "during"
            else f"Successfully assigned {oracle.NS}/{name} to fixture-worker"}
    return {"apiVersion": "v1", "kind": "EventList", "metadata": {}, "items": [item]}


@pytest.fixture
def evidence(tmp_path):
    for path in ("nodes-before.json", "nodes-after.json"):
        write(tmp_path / path, node())
    for phase in oracle.PHASES:
        d = tmp_path / phase
        d.mkdir()
        write(d / "pod.json", pod(phase))
        write(d / "events.json", events(phase))
    d = tmp_path / "during"
    write(d / "observer.json", pod("during"))
    report = {"schema_version": "sre.pod-diagnosis/v1", "target": {"Namespace": oracle.NS, "Name": "cpu-during", "UID": "uid-during"},
              "resource_version": "rv-during", "raw_sha256": oracle.digest((d / "observer.json").read_bytes()),
              "assessment": {"status": "SIGNALS_PRESENT", "reason": "pod scheduling signal requires independent investigation",
              "findings": [{"container": "", "code": "PodUnschedulable", "temporal_scope": "current"}],
              "root_cause_verified": False, "recovery_verified": False}, "source_authenticated": False}
    write(d / "report.json", report)
    return tmp_path


def test_three_phases(evidence):
    cap = oracle.node(oracle.read(evidence / "nodes-before.json"))
    phases = {p: oracle.phase_data(evidence, p, cap) for p in oracle.PHASES}
    assert phases["during"]["bound_node"] == ""
    assert phases["before"]["bound_node"] == phases["after"]["bound_node"] == "fixture-worker"
    assert len({v["normalized_spec_sha256"] for v in phases.values()}) == 1


@pytest.mark.parametrize("variant", ["taint", "not_ready", "multi_node", "wrong_capacity"])
def test_node_invalid(variant):
    obj = node()
    item = obj["items"][0]
    if variant == "taint":
        item["spec"]["taints"] = [{"key": "not-ready"}]
    elif variant == "not_ready":
        item["status"]["conditions"][0]["status"] = "False"
    elif variant == "multi_node":
        obj["items"].append(item)
    else:
        item["status"]["allocatable"]["cpu"] = "not CPU"
    with pytest.raises(ValueError):
        oracle.node(json.dumps(obj).encode())


@pytest.mark.parametrize("variant", ["wrong_uid", "wrong_reporter", "mixed_reason", "wrong_type", "wrong_message", "paged"])
def test_event_invalid(variant):
    obj = events("during")
    item = obj["items"][0]
    if variant == "wrong_uid":
        item["involvedObject"]["uid"] = "different"
    elif variant == "wrong_reporter":
        item["reportingComponent"] = "not-scheduler"
    elif variant == "mixed_reason":
        item["message"] = "0/1 nodes are available: 1 Insufficient cpu, 1 Insufficient memory."
    elif variant == "wrong_type":
        item["type"] = "Normal"
    elif variant == "wrong_message":
        item["message"] = "0/1 nodes are available: 1 node(s) had untolerated taint."
    else:
        obj["metadata"]["continue"] = "next"
    with pytest.raises(ValueError):
        oracle.event(json.dumps(obj).encode(), "cpu-during", "uid-during", "during", "fixture-worker")


def test_observer_and_admin_mismatch(evidence):
    value = pod("during")
    value["metadata"]["resourceVersion"] = "changed"
    write(evidence / "during" / "observer.json", value)
    with pytest.raises(ValueError, match="disagreement"):
        oracle.phase_data(evidence, "during", oracle.node(oracle.read(evidence / "nodes-before.json")))


def test_native_replay_and_receipt(evidence):
    binary = os.getenv("SRE_SCHEDULING_TEST_NATIVE")
    if not binary:
        pytest.skip("set SRE_SCHEDULING_TEST_NATIVE to exact-revision Go binary")
    sha = "a" * 40
    receipt = oracle.review(evidence, sha, "control-plane-fixture", Path(binary))
    assert receipt["scope"] == "scheduler_binding_only"
    assert receipt["workload_recovery_verified"] is False
    assert receipt["source_authenticated"] is False
    write(evidence / "receipt.json", receipt)
    assert oracle.review(evidence, sha, "control-plane-fixture", Path(binary)) == receipt
    receipt["workload_recovery_verified"] = True
    write(evidence / "receipt.json", receipt)
    with pytest.raises(ValueError, match="receipt mismatch"):
        oracle.review(evidence, sha, "control-plane-fixture", Path(binary))


@pytest.mark.parametrize("persistent", [False, True])
def test_replay_uses_captured_report_bytes(evidence, monkeypatch, persistent):
    binary = os.getenv("SRE_SCHEDULING_TEST_NATIVE")
    if not binary:
        pytest.skip("set SRE_SCHEDULING_TEST_NATIVE to exact-revision Go binary")
    report = evidence / "during" / "report.json"
    original = report.read_bytes()
    run = oracle.subprocess.run

    def replace(args, **kwargs):
        assert Path(args[-1]) != report
        report.write_bytes(b'{"forged":true}')
        try:
            return run(args, **kwargs)
        finally:
            if not persistent:
                report.write_bytes(original)

    monkeypatch.setattr(oracle.subprocess, "run", replace)
    if persistent:
        with pytest.raises(ValueError, match="phase evidence changed"):
            oracle.review(evidence, "a" * 40, "control-plane-fixture", Path(binary))
    else:
        assert oracle.review(evidence, "a" * 40, "control-plane-fixture", Path(binary))["native_report_replayed"]
