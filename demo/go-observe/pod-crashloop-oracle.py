#!/usr/bin/env python3
"""Offline-replayable Oracle for one disposable, controlled CrashLoop lab.

The injector/admin and restricted observer are separate roles. This is not
production evidence authentication, automatic remediation, or a generic RCA.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

NAMESPACE = "sre-crashloop-lab"
POD = "recoverable-crash"
PHASES = ("before", "during", "after")
FILES = ("admin-before.json", "observer.json", "probe.txt", "admin-after.json",
         "events.json", "report.json")
MAX_BYTES = 2 << 20


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def strict(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(_):
        raise ValueError("non-finite JSON number")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def read(path):
    require(not path.is_symlink() and path.is_file(), "missing or aliased evidence file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(0 < len(raw) <= MAX_BYTES, "empty or oversized evidence")
    return raw


def exact_inventory(path, expected):
    require(not path.is_symlink() and path.is_dir()
            and {p.name for p in path.iterdir()} == set(expected), "unexpected evidence inventory")


def target(uid):
    require(re.fullmatch(r"[A-Za-z0-9._-]{1,128}", uid) is not None, "invalid expected Pod UID")
    return {"Namespace": NAMESPACE, "Name": POD, "UID": uid}


def rv(meta):
    value = meta["resourceVersion"]
    require(type(value) is str and value not in ("", "0") and len(value) <= 256, "invalid resourceVersion")
    return value


def restart(status):
    value = status["restartCount"]
    require(type(value) is int and 0 <= value <= 2**31 - 1, "invalid restart count")
    return value


def running(status):
    return (set(status["state"]) == {"running"} and type(status["state"]["running"]) is dict
            and status["ready"] is True)


def event_uids(raw, uid):
    events = strict(raw)
    require(events["apiVersion"] == "v1" and events["kind"] == "EventList", "expected core/v1 EventList")
    meta = events["metadata"]
    rv(meta)
    require(meta.get("continue", "") == "" and type(meta.get("remainingItemCount", 0)) is int
            and meta.get("remainingItemCount", 0) == 0, "incomplete EventList")
    require(type(events["items"]) is list and len(events["items"]) <= 128, "invalid EventList")
    seen, matches = set(), []
    for item in events["items"]:
        ref = item["involvedObject"]
        em = item["metadata"]
        eid = em["uid"]
        require(type(eid) is str and bool(eid) and eid not in seen and em["namespace"] == NAMESPACE
                and (ref["apiVersion"], ref["kind"], ref["namespace"], ref["name"], ref["uid"])
                == ("v1", "Pod", NAMESPACE, POD, uid), "Event identity mismatch")
        seen.add(eid)
        reporters = {source for source in (item.get("source", {}).get("component"),
                                           item.get("reportingComponent")) if source}
        if (reporters == {"kubelet"} and item.get("type") == "Warning" and item.get("reason") == "BackOff"
                and ref.get("fieldPath") == "spec.containers{app}"
                and isinstance(item.get("message"), str)
                and item["message"].startswith("Back-off restarting failed container")):
            matches.append(eid)
    return sorted(matches)


def capture_phase(path, name, uid):
    require(name in PHASES, "unknown phase")
    expected = target(uid)
    exact_inventory(path, FILES)
    evidence = {filename: read(path / filename) for filename in FILES}
    pod = strict(evidence["observer.json"])
    # Exact object and resourceVersion agreement across independent admin reads
    # sandwiching the observer capture and app-level probe. No RV ordering assumed.
    require(all(canonical(strict(evidence[filename])) == canonical(pod)
                for filename in ("admin-before.json", "admin-after.json")), "independent Pod snapshot changed")
    meta = pod["metadata"]
    require(pod["apiVersion"] == "v1" and pod["kind"] == "Pod"
            and (meta["namespace"], meta["name"], meta["uid"]) == (NAMESPACE, POD, uid)
            and not meta.get("deletionTimestamp"), "Pod identity mismatch")
    version = rv(meta)
    spec, status = pod["spec"], pod["status"]
    require(spec["restartPolicy"] == "Always" and sorted(c["name"] for c in spec["containers"]) == ["app", "witness"]
            and status["phase"] == "Running", "unexpected Pod spec or phase")
    entries = status["containerStatuses"]
    require(type(entries) is list and len(entries) == 2 and sorted(c["name"] for c in entries) == ["app", "witness"],
            "incomplete container statuses")
    app, witness = ({c["name"]: c for c in entries}[name] for name in ("app", "witness"))
    app_restarts = restart(app)
    app_id = app.get("containerID", "")
    require(type(app_id) is str, "invalid app container ID")
    witness_id = witness["containerID"]
    require(running(witness) and restart(witness) == 0 and type(witness_id) is str and bool(witness_id),
            "witness must remain running and never restart")
    backoffs = event_uids(evidence["events.json"], uid)
    if name == "during":
        previous = app["lastState"]["terminated"]
        require(set(app["state"]) == {"waiting"} and app["state"]["waiting"]["reason"] == "CrashLoopBackOff"
                and app["ready"] is False and app_restarts > 0 and type(previous["exitCode"]) is int
                and previous["exitCode"] == 42 and previous["reason"] == "Error" and bool(backoffs),
                "missing controlled CrashLoop, exit 42 or kubelet BackOff")
        require(evidence["probe.txt"] == b"sentinel=present\nprobe=unreachable\n", "fault probe did not fail")
        findings = [{"container": "app", "code": "CrashLoopBackOff", "temporal_scope": "current"}]
        state = "SIGNALS_PRESENT"
    else:
        require(running(app) and bool(app_id) and (app_restarts == 0 if name == "before" else app_restarts > 0),
                "expected running ready app")
        if name == "before":
            require(not backoffs, "baseline already contains kubelet BackOff")
        require(evidence["probe.txt"] == b"sentinel=absent\nprobe=ok\n", "healthy probe did not succeed")
        findings, state = [], "UNKNOWN"

    report = strict(evidence["report.json"])
    assessment = report["assessment"]
    require(report["schema_version"] == "sre.pod-diagnosis/v1" and report["target"] == expected
            and report["resource_version"] == version and report["raw_sha256"] == digest(evidence["observer.json"])
            and report["source_authenticated"] is False and assessment["root_cause_verified"] is False
            and assessment["recovery_verified"] is False and assessment["status"] == state
            and canonical(assessment["findings"]) == canonical(findings), "native report contradicts independent witness")
    observation = {"resource_version": version, "spec_sha256": digest(canonical(spec).encode()),
            "app_restart_count": app_restarts, "app_container_id": app_id, "witness_container_id": witness_id,
            "backoff_event_uids": backoffs, "sha256": {filename: digest(raw) for filename, raw in evidence.items()}}
    return observation, evidence


def phase(path, name, uid):
    observation, _ = capture_phase(path, name, uid)
    return observation


def native_verify(native, uid, observation, evidence):
    # The receipt's hashes name this captured byte snapshot, not whatever
    # files happen to exist by the time the independent process opens them.
    with tempfile.TemporaryDirectory(prefix="sre-crashloop-replay-") as directory:
        report_path = Path(directory) / "report.json"
        report_path.write_bytes(evidence["report.json"])
        result = subprocess.run([str(native), "verify-pod-report", "--namespace", NAMESPACE, "--pod", POD,
                                 "--uid", uid, "--sha256", observation["sha256"]["observer.json"],
                                 "--report", str(report_path)],
                                input=evidence["observer.json"], capture_output=True, timeout=10)
    require(result.returncode == 0 and result.stdout == b"STRUCTURALLY_LINKED\n", "native replay rejected")


def capture_observations(root, uid):
    inventory = {p.name for p in root.iterdir()}
    require(not root.is_symlink() and inventory in (set(PHASES), set(PHASES) | {"receipt.json"}),
            "unexpected experiment inventory")
    captures = {name: capture_phase(root / name, name, uid) for name in PHASES}
    observations = {name: capture[0] for name, capture in captures.items()}
    before, during, after = (observations[name] for name in PHASES)
    require(len({row["resource_version"] for row in observations.values()}) == 3
            and len({row["witness_container_id"] for row in observations.values()}) == 1
            and len({row["spec_sha256"] for row in observations.values()}) == 1
            and before["app_container_id"] != after["app_container_id"]
            and before["app_restart_count"] < during["app_restart_count"] <= after["app_restart_count"],
            "no stable-witness restart progression")
    return observations, {name: capture[1] for name, capture in captures.items()}


def collect_observations(root, uid):
    observations, _ = capture_observations(root, uid)
    return observations


def review(root, uid, sha, native):
    require(re.fullmatch(r"[a-f0-9]{40}", sha) is not None, "invalid expected checkout")
    observations, snapshots = capture_observations(root, uid)
    for name, observation in observations.items():
        native_verify(native, uid, observation, snapshots[name])
    # Detect persistent changes during replay before emitting a receipt. The
    # native check above still uses captured bytes even if a change is transient.
    for name, evidence in snapshots.items():
        path = root / name
        exact_inventory(path, FILES)
        require(all(read(path / filename) == raw for filename, raw in evidence.items()),
                "evidence changed during replay")
    receipt = {"schema_version": "sre.crashloop-lab/v1", "git_sha": sha, "target": target(uid),
               "observations": observations, "verdict": "MATCHED_CONTROLLED_CRASHLOOP_RECOVERY",
               "native_reports_replayed": True, "source_authenticated": False,
               "live_execution_authenticated": False,
               "production_eligible": False, "execution_authorized": False}
    if (root / "receipt.json").exists() or (root / "receipt.json").is_symlink():
        require(canonical(strict(read(root / "receipt.json"))) == canonical(receipt), "receipt mismatch")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("phase", "verify"))
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--uid", required=True)
    parser.add_argument("--phase", choices=PHASES)
    parser.add_argument("--expected-sha")
    parser.add_argument("--native", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "phase":
            require(args.phase is not None, "phase required")
            result = phase(args.directory, args.phase, args.uid)
        else:
            require(args.expected_sha is not None and args.native is not None, "exact SHA and native verifier required")
            result = review(args.directory, args.uid, args.expected_sha, args.native.resolve(strict=True))
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError, RecursionError, subprocess.SubprocessError) as exc:
        print("UNKNOWN: crashloop lab evidence rejected: " + str(exc), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
