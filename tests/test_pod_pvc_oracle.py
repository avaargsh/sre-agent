"""Synthetic contract tests; live PV controller execution is a separate lab."""
import importlib.util
import json
import os
from pathlib import Path

import pytest
from test_pod_scheduling_oracle import node, pod, events, write

SPEC = importlib.util.spec_from_file_location(
    "pvc_oracle", Path(__file__).resolve().parents[1] / "demo/go-observe/pod-pvc-oracle.py")
oracle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(oracle)
MESSAGE = '0/1 nodes are available: persistentvolumeclaim "work-data" not found. not found'


@pytest.fixture
def evidence(tmp_path):
    for phase in ("before", "after"):
        write(tmp_path / f"nodes-{phase}.json", node())
    for phase in oracle.common.PHASES:
        path = tmp_path / phase
        path.mkdir()
        p = pod(phase)
        name, uid = ("pvc-before", "control") if phase == "before" else (oracle.TARGET, "same-target")
        p["metadata"].update(namespace=oracle.NS, name=name, uid=uid)
        p["spec"]["containers"][0]["resources"]["requests"]["cpu"] = "10m"
        if phase != "before":
            p["spec"]["volumes"] = [{"name": "data", "persistentVolumeClaim": {"claimName": oracle.CLAIM}}]
            p["spec"]["containers"][0]["volumeMounts"] = [{"name": "data", "mountPath": "/data"}]
        if phase == "during":
            p["status"]["conditions"][0]["message"] = MESSAGE
        write(path / "pod.json", p)
        e = events(phase)
        e["items"][0]["metadata"]["namespace"] = oracle.NS
        e["items"][0]["involvedObject"].update(namespace=oracle.NS, name=name, uid=uid)
        e["items"][0]["message"] = MESSAGE if phase == "during" else f"Successfully assigned {oracle.NS}/{name} to fixture-worker"
        write(path / "events.json", e)
        claims = []
        if phase == "after":
            claims.append({"metadata": {"namespace": oracle.NS, "name": oracle.CLAIM, "uid": "claim-uid",
                    "annotations": {"pv.kubernetes.io/bind-completed": "yes"}},
                "spec": {"volumeName": oracle.VOLUME, "storageClassName": "", "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Mi"}}}, "status": {"phase": "Bound"}})
            write(path / "volume.json", {"apiVersion": "v1", "kind": "PersistentVolume",
                "metadata": {"name": oracle.VOLUME, "uid": "pv-uid",
                    "annotations": {"pv.kubernetes.io/bound-by-controller": "yes"}},
                "spec": {"claimRef": {"namespace": oracle.NS, "name": oracle.CLAIM, "uid": "claim-uid"},
                    "capacity": {"storage": "1Mi"}, "accessModes": ["ReadWriteOnce"],
                    "hostPath": {"path": "/tmp/sre-pvc-lab-static"}},
                "status": {"phase": "Bound"}})
        write(path / "claims.json", {"apiVersion": "v1", "kind": "PersistentVolumeClaimList", "metadata": {}, "items": claims})
        if phase == "during":
            write(path / "observer.json", p)
            write(path / "report.json", {"schema_version": "sre.pod-diagnosis/v1",
                "target": {"Namespace": oracle.NS, "Name": name, "UID": uid},
                "resource_version": p["metadata"]["resourceVersion"],
                "raw_sha256": oracle.digest((path / "observer.json").read_bytes()),
                "assessment": {"status": "SIGNALS_PRESENT", "reason": "pod scheduling signal requires independent investigation",
                    "findings": [{"container": "", "code": "PodUnschedulable", "temporal_scope": "current"}],
                    "root_cause_verified": False, "recovery_verified": False}, "source_authenticated": False})
    return tmp_path


def phases(root):
    cap = oracle.common.node(oracle.read(root / "nodes-before.json"))
    facts = {phase: oracle.capture_phase(root, phase, cap)[0] for phase in oracle.common.PHASES}
    oracle.pair(facts)
    return facts


@pytest.mark.parametrize("suffix", ["", ".", ". not found", ". preemption: 0/1 nodes are available: 1 Preemption is not helpful for scheduling."])
def test_scheduler_message(suffix):
    assert oracle.missing_claim('0/1 nodes are available: persistentvolumeclaim "work-data" not found' + suffix)
    assert not oracle.missing_claim('0/1 nodes are available: persistentvolumeclaim "work-data" not found, 1 Insufficient cpu.')


def test_same_pod_binding(evidence):
    facts = phases(evidence)
    assert facts["during"]["uid"] == facts["after"]["uid"]
    assert facts["during"]["claim_present"] is False
    assert facts["after"]["claim_uid"] == "claim-uid"


@pytest.mark.parametrize("variant", ["present", "continuation", "unbound", "wrong_claim_uid", "wrong_claim_name",
                                     "wrong_reason", "replacement", "mutated_spec", "wrong_event_uid", "missing_controller_binding"])
def test_reject_invalid_evidence(evidence, variant):
    paths = {"present": "during/claims.json", "continuation": "during/claims.json", "unbound": "after/claims.json",
             "wrong_claim_uid": "after/volume.json", "wrong_claim_name": "after/pod.json",
             "wrong_reason": "during/events.json", "replacement": "after/pod.json",
             "mutated_spec": "after/pod.json", "wrong_event_uid": "after/events.json", "missing_controller_binding": "after/volume.json"}
    path = evidence / paths[variant]
    obj = json.loads(path.read_text())
    if variant == "present":
        obj["items"] = [{}]
    elif variant == "continuation":
        obj["metadata"]["continue"] = "more"
    elif variant == "unbound":
        obj["items"][0]["status"]["phase"] = "Pending"
    elif variant == "wrong_claim_uid":
        obj["spec"]["claimRef"]["uid"] = "old"
    elif variant == "missing_controller_binding":
        obj["metadata"].pop("annotations")
    elif variant == "wrong_claim_name":
        obj["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"] = "different"
    elif variant == "wrong_reason":
        obj["items"][0]["message"] = "0/1 nodes are available: 1 Insufficient cpu."
    elif variant == "replacement":
        obj["metadata"]["uid"] = "new-target"
        event_path = evidence / "after/events.json"
        event_obj = json.loads(event_path.read_text())
        event_obj["items"][0]["involvedObject"]["uid"] = "new-target"
        write(event_path, event_obj)
    elif variant == "mutated_spec":
        obj["spec"]["containers"][0]["resources"]["requests"]["memory"] = "32Mi"
    else:
        obj["items"][0]["involvedObject"]["uid"] = "wrong"
    write(path, obj)
    with pytest.raises(ValueError):
        phases(evidence)


def test_native_and_receipt(evidence):
    native = os.getenv("SRE_SCHEDULING_TEST_NATIVE")
    if not native:
        pytest.skip("set SRE_SCHEDULING_TEST_NATIVE to Go binary")
    receipt = oracle.review(evidence, "a" * 40, "control-plane-fixture", Path(native))
    assert receipt["verdict"] == "MATCHED_CONTROLLED_MISSING_PVC_SCHEDULING_RECOVERY"
    assert receipt["scope"] == "scheduler_binding_only"
    assert receipt["workload_recovery_verified"] is False
    assert receipt["source_authenticated"] is False
    write(evidence / "receipt.json", receipt)
    assert oracle.review(evidence, "a" * 40, "control-plane-fixture", Path(native)) == receipt


@pytest.mark.parametrize("phase", ["before", "during", "after"])
def test_pod_request_exceeds_node_capacity(evidence, phase):
    raw = (evidence / phase / "pod.json").read_bytes()
    capacity = {"name": "fixture-worker", "uid": "node-uid", "allocatable_mcpu": 9}
    with pytest.raises(ValueError, match="CPU request exceeds node capacity"):
        oracle.pod_facts(raw, phase, capacity)


@pytest.mark.parametrize("phase", ["before", "during", "after"])
def test_pod_request_equals_node_capacity(evidence, phase):
    raw = (evidence / phase / "pod.json").read_bytes()
    capacity = {"name": "fixture-worker", "uid": "node-uid", "allocatable_mcpu": 10}
    assert oracle.pod_facts(raw, phase, capacity)["pod_phase"] == "Pending"
