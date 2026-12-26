#!/usr/bin/env python3
"""Controlled scheduler binding oracle; deliberately NOT workload recovery.

Tests may use an isolated real scheduler with an operator-authored Node
fixture. That exercises real scheduling, not a real kubelet or node.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

NS = "sre-scheduling-lab"
PHASES = ("before", "during", "after")
MAX_BYTES = 2 << 20
HEALTHY_CPU = "10m"
FAULT_CPU = "100001"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def decode(raw):
    def unique(rows):
        obj = {}
        for k, v in rows:
            require(k not in obj, "duplicate JSON key")
            obj[k] = v
        return obj

    def bad(_):
        raise ValueError("invalid JSON constant")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad)


def read(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "evidence must be a regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_BYTES + 1)
    finally:
        os.close(fd)
    require(0 < len(raw) <= MAX_BYTES, "invalid evidence byte count")
    return raw


def cpu(quantity):
    require(type(quantity) is str and re.fullmatch(r"[1-9][0-9]{0,9}m?", quantity), "unsupported CPU quantity")
    return int(quantity[:-1]) if quantity.endswith("m") else int(quantity) * 1000


def ident(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9._-]{1,253}", value), "invalid identity")
    return value


def node(raw):
    data = decode(raw)
    require(data["apiVersion"] == "v1" and data["kind"] == "NodeList" and
            data["metadata"].get("continue", "") == "" and len(data["items"]) == 1,
            "lab needs exactly one complete Node")
    item = data["items"][0]
    meta, spec, status = item["metadata"], item["spec"], item["status"]
    require(not spec.get("unschedulable", False) and not spec.get("taints") and not meta.get("deletionTimestamp"),
            "Node not eligible")
    ready = [c for c in status["conditions"] if c["type"] == "Ready"]
    require(len(ready) == 1 and ready[0]["status"] == "True", "Node not Ready")
    return {"name": ident(meta["name"]), "uid": ident(meta["uid"]),
            "allocatable_mcpu": cpu(status["allocatable"]["cpu"])}


def event(raw, name, uid, phase, node_name, namespace=NS, failure=None):
    if failure is None:
        failure = cpu_failure
    data = decode(raw)
    require(data["apiVersion"] == "v1" and data["kind"] == "EventList" and
            data["metadata"].get("continue", "") == "" and len(data["items"]) <= 128,
            "invalid EventList")
    matches, seen = [], set()
    for item in data["items"]:
        ref, meta = item["involvedObject"], item["metadata"]
        event_uid = ident(meta["uid"])
        require(event_uid not in seen and meta["namespace"] == namespace and
                (ref["apiVersion"], ref["kind"], ref["namespace"], ref["name"], ref["uid"]) ==
                ("v1", "Pod", namespace, name, uid), "Event identity mismatch")
        seen.add(event_uid)
        reporters = {r for r in (item.get("source", {}).get("component"),
                                  item.get("reportingComponent")) if r}
        if reporters != {"default-scheduler"}:
            continue
        message = item.get("message", "")
        if phase == "during":
            if item.get("type") == "Warning" and item.get("reason") == "FailedScheduling" and failure(message):
                matches.append(event_uid)
        elif item.get("type") == "Normal" and item.get("reason") == "Scheduled" and message == f"Successfully assigned {namespace}/{name} to {node_name}":
            matches.append(event_uid)
    require(bool(matches), "no matching scheduler Event")
    return sorted(matches)


def cpu_failure(message):
    # One eligible node, CPU the only stated filter failure; preemption text
    # after the first sentence is deliberately not used as evidence.
    return type(message) is str and (message == "0/1 nodes are available: 1 Insufficient cpu" or
                                     message.startswith("0/1 nodes are available: 1 Insufficient cpu."))


def pod_phase(raw, phase, capacity):
    obj = decode(raw)
    meta, spec, status = obj["metadata"], obj["spec"], obj["status"]
    name = "cpu-" + phase
    require(obj["apiVersion"] == "v1" and obj["kind"] == "Pod" and
            (meta["namespace"], meta["name"]) == (NS, name) and not meta.get("deletionTimestamp"),
            "Pod identity mismatch")
    uid, rv = ident(meta["uid"]), ident(meta["resourceVersion"])
    require(spec["schedulerName"] == "default-scheduler" and len(spec["containers"]) == 1 and
            not spec.get("initContainers") and not spec.get("ephemeralContainers") and
            not spec.get("nodeSelector") and not spec.get("affinity") and not spec.get("schedulingGates") and
            not spec.get("overhead") and not spec.get("resourceClaims") and not spec.get("resources"),
            "unexpected scheduling constraints")
    app = spec["containers"][0]
    require(app["name"] == "app" and app["image"] == "busybox:1.36.1" and
            app["command"] == ["sh", "-c", "sleep 600"], "unexpected controlled workload")
    request = app["resources"]["requests"]["cpu"]
    if phase == "during":
        require(request == FAULT_CPU and cpu(request) > capacity["allocatable_mcpu"] and
                not spec.get("nodeName") and status["phase"] == "Pending" and not status.get("containerStatuses"),
                "fault is not an impossible pending CPU request")
        conditions = [c for c in status.get("conditions", []) if c["type"] == "PodScheduled"]
        require(len(conditions) == 1 and conditions[0]["status"] == "False" and
                conditions[0]["reason"] == "Unschedulable" and cpu_failure(conditions[0]["message"]),
                "missing independent CPU scheduler condition")
    else:
        require(request == HEALTHY_CPU and cpu(request) <= capacity["allocatable_mcpu"] and
                spec["nodeName"] == capacity["name"] and status["phase"] in ("Pending", "Running"),
                "replacement is not scheduler-bound")
    # Compare the complete admitted Pod spec, permitting only the explicitly
    # controlled resource request and the scheduler's own binding.
    spec = json.loads(canonical(spec))
    spec.pop("nodeName", None)
    spec["containers"][0]["resources"]["requests"]["cpu"] = HEALTHY_CPU
    return {"uid": uid, "resource_version": rv, "normalized_spec_sha256": digest(canonical(spec).encode()),
            "cpu": request, "bound_node": obj["spec"].get("nodeName", ""), "pod_phase": status["phase"]}


def validate_observer(raw, facts, namespace, name):
    require(canonical(decode(raw["pod.json"])) == canonical(decode(raw["observer.json"])), "observer/admin disagreement")
    report = decode(raw["report.json"])
    require(report["schema_version"] == "sre.pod-diagnosis/v1" and
            report["target"] == {"Namespace": namespace, "Name": name, "UID": facts["uid"]} and
            report["resource_version"] == facts["resource_version"] and report["raw_sha256"] == digest(raw["observer.json"]) and
            report["source_authenticated"] is False and report["assessment"]["root_cause_verified"] is False and
            report["assessment"]["recovery_verified"] is False and report["assessment"]["status"] == "SIGNALS_PRESENT" and
            report["assessment"]["findings"] == [{"container": "", "code": "PodUnschedulable", "temporal_scope": "current"}],
            "native report must remain a noncausal Pod-level signal")


def capture_phase(root, phase, capacity):
    path = root / phase
    expected = {"pod.json", "events.json"} | ({"observer.json", "report.json"} if phase == "during" else set())
    require(path.is_dir() and not path.is_symlink() and {p.name for p in path.iterdir()} == expected,
            "unexpected phase inventory")
    raw = {name: read(path / name) for name in expected}
    facts = pod_phase(raw["pod.json"], phase, capacity)
    facts["event_uids"] = event(raw["events.json"], "cpu-" + phase, facts["uid"], phase, capacity["name"])
    if phase == "during":
        validate_observer(raw, facts, NS, "cpu-during")
    facts["sha256"] = {name: digest(data) for name, data in sorted(raw.items())}
    return facts, raw


def phase_data(root, phase, capacity):
    facts, _ = capture_phase(root, phase, capacity)
    return facts


def review(root, sha, mode, native, *, capture=None, pair=None, namespace=NS,
           target="cpu-during", verdict="MATCHED_CONTROLLED_CPU_SCHEDULING_RECOVERY"):
    if capture is None:
        capture = capture_phase
    require(re.fullmatch(r"[a-f0-9]{40}", sha), "invalid checkout SHA")
    require(mode in ("kind-node", "control-plane-fixture"), "invalid lab mode")
    expected = set(PHASES) | {"nodes-before.json", "nodes-after.json"}
    require(not root.is_symlink() and {p.name for p in root.iterdir()} in (expected, expected | {"receipt.json"}),
            "unexpected evidence inventory")
    before, after = (read(root / f"nodes-{phase}.json") for phase in ("before", "after"))
    capacity = node(before)
    require(capacity == node(after), "node identity/capacity changed")
    captures = {phase: capture(root, phase, capacity) for phase in PHASES}
    observations = {phase: item[0] for phase, item in captures.items()}
    if pair is None:
        require(len({v["uid"] for v in observations.values()}) == 3 and
                len({v["normalized_spec_sha256"] for v in observations.values()}) == 1,
                "replacement identity/spec mismatch")
    else:
        pair(observations)
    fault = observations["during"]
    # Replay exactly the captured, hashed bytes, not a second read of mutable
    # input files. The private report path is inaccessible to the lab writer.
    raw = captures["during"][1]
    with tempfile.TemporaryDirectory(prefix="sre-scheduler-replay-") as directory:
        report_path = Path(directory) / "report.json"
        report_path.write_bytes(raw["report.json"])
        result = subprocess.run([str(native), "verify-pod-report", "--namespace", namespace, "--pod", target,
                                 "--uid", fault["uid"], "--sha256", fault["sha256"]["observer.json"],
                                 "--report", str(report_path)], input=raw["observer.json"],
                                capture_output=True, timeout=10)
    require(result.returncode == 0 and result.stdout == b"STRUCTURALLY_LINKED\n", "native replay rejected")
    require(not root.is_symlink() and {p.name for p in root.iterdir()} in (expected, expected | {"receipt.json"})
            and read(root / "nodes-before.json") == before and read(root / "nodes-after.json") == after,
            "node evidence or inventory changed during replay")
    for phase, (_, snapshot) in captures.items():
        path = root / phase
        require(not path.is_symlink() and {p.name for p in path.iterdir()} == set(snapshot)
                and all(read(path / name) == data for name, data in snapshot.items()),
                "phase evidence changed during replay")
    receipt = {"schema_version": "sre.scheduling-lab/v1", "git_sha": sha, "lab_mode": mode,
               "verdict": verdict, "scope": "scheduler_binding_only",
               "node": capacity, "node_source_sha256": {"before": digest(before), "after": digest(after)},
               "observations": observations, "native_report_replayed": True, "workload_recovery_verified": False,
               "source_authenticated": False, "live_execution_authenticated": False,
               "production_eligible": False, "execution_authorized": False}
    if (root / "receipt.json").exists() or (root / "receipt.json").is_symlink():
        require(canonical(decode(read(root / "receipt.json"))) == canonical(receipt), "receipt mismatch")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("verify", "phase"))
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--phase", choices=PHASES)
    parser.add_argument("--expected-sha")
    parser.add_argument("--mode", choices=("kind-node", "control-plane-fixture"))
    parser.add_argument("--native", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "phase":
            require(args.phase is not None, "phase required")
            result = phase_data(args.directory, args.phase, node(read(args.directory / "nodes-before.json")))
        else:
            require(args.expected_sha and args.mode and args.native, "exact SHA/mode/native required")
            result = review(args.directory, args.expected_sha, args.mode, args.native.resolve(strict=True))
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError, RecursionError, subprocess.SubprocessError) as exc:
        print("UNKNOWN: scheduling evidence rejected: " + str(exc), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
