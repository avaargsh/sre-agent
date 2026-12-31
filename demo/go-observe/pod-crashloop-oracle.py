#!/usr/bin/env python3
"""Offline-replayable Oracle for disposable same-Pod failure and recovery labs.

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
LIVENESS_PHASES = ("before", "injected", "during", "after", "stable")
FILES = ("admin-before.json", "observer.json", "probe.txt", "admin-after.json",
         "events.json", "report.json")
MAX_BYTES = 2 << 20
SCENARIOS = {
    "crashloop": (NAMESPACE, POD, 42, "Error", "sre.crashloop-lab/v1", "MATCHED_CONTROLLED_CRASHLOOP_RECOVERY"),
    "memory-limit": ("sre-memory-lab", "recoverable-memory", 137, "OOMKilled",
                     "sre.memory-limit-lab/v1", "MATCHED_CONTROLLED_MEMORY_LIMIT_RECOVERY"),
    "liveness": ("sre-liveness-lab", "recoverable-liveness", 0, "Completed",
                 "sre.liveness-lab/v1", "MATCHED_CONTROLLED_LIVENESS_RESTART_RECOVERY"),
}
LIVENESS_APP_SHA256 = "4618b97a9983ac7b553582d5b5568083b44d386e96a82798e591269acf0999ef"
MEMORY_INJECTOR_SHA256 = "30231e80feca6f3315efcdb5c4a1162af53cd67800677b63f5e65ed386f1abfa"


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


def target(uid, scenario="crashloop"):
    require(scenario in SCENARIOS, "unknown lifecycle scenario")
    namespace, pod, *_ = SCENARIOS[scenario]
    require(re.fullmatch(r"[A-Za-z0-9._-]{1,128}", uid) is not None, "invalid expected Pod UID")
    return {"Namespace": namespace, "Name": pod, "UID": uid}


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


def event_signals(raw, uid, scenario="crashloop"):
    namespace, pod, *_ = SCENARIOS[scenario]
    events = strict(raw)
    require(events["apiVersion"] == "v1" and events["kind"] == "EventList", "expected core/v1 EventList")
    meta = events["metadata"]
    rv(meta)
    require(meta.get("continue", "") == "" and type(meta.get("remainingItemCount", 0)) is int
            and meta.get("remainingItemCount", 0) == 0, "incomplete EventList")
    require(type(events["items"]) is list and len(events["items"]) <= 128, "invalid EventList")
    seen, matches, failed, killed = set(), [], {}, {}
    for item in events["items"]:
        ref = item["involvedObject"]
        em = item["metadata"]
        eid = em["uid"]
        require(type(eid) is str and bool(eid) and eid not in seen and em["namespace"] == namespace
                and (ref["apiVersion"], ref["kind"], ref["namespace"], ref["name"], ref["uid"])
                == ("v1", "Pod", namespace, pod, uid), "Event identity mismatch")
        seen.add(eid)
        reporters = {source for source in (item.get("source", {}).get("component"),
                                           item.get("reportingComponent")) if source}
        if (reporters == {"kubelet"} and item.get("type") == "Warning" and item.get("reason") == "BackOff"
                and ref.get("fieldPath") == "spec.containers{app}"
                and isinstance(item.get("message"), str)
                and item["message"].startswith("Back-off restarting failed container")):
            matches.append(eid)
        if scenario == "liveness" and reporters == {"kubelet"} and ref.get("fieldPath") == "spec.containers{app}":
            key = (item.get("type"), item.get("reason"), item.get("message"))
            bucket = None
            if key == ("Warning", "Unhealthy", "Liveness probe failed: HTTP probe failed with statuscode: 503"):
                bucket = failed
            elif key == ("Normal", "Killing", "Container app failed liveness probe, will be restarted"):
                bucket = killed
            if bucket is not None:
                count = item.get("count", 1)
                # The core/v1 kubelet recorder may aggregate repeated Events.
                # Never treat malformed or conflicting counters as repetitions.
                require(type(count) is int and 1 <= count <= 2**31 - 1
                        and not item.get("series"), "invalid liveness Event count")
                bucket[eid] = count
    return sorted(matches), failed, killed


def event_uids(raw, uid, scenario="crashloop"):
    return event_signals(raw, uid, scenario)[0]


def bounded_spec(spec, scenario):
    """Admit only the pinned, bounded, non-privileged two-container fixtures."""
    liveness = scenario == "liveness"
    account = "liveness-workload" if liveness else "memory-workload"
    app_digest = LIVENESS_APP_SHA256 if liveness else MEMORY_INJECTOR_SHA256
    require(spec.get("automountServiceAccountToken") is False
            and spec.get("serviceAccountName") == account
            and not any(spec.get(key) for key in ("hostNetwork", "hostPID", "hostIPC", "initContainers",
                                                   "ephemeralContainers", "resources")), "unsafe bounded lab Pod spec")
    if liveness:
        require(spec.get("terminationGracePeriodSeconds") == 5, "unexpected liveness termination grace")
    volumes = spec["volumes"]
    require(type(volumes) is list and len(volumes) == 1 and set(volumes[0]) == {"name", "emptyDir"}
            and volumes[0]["name"] == "control" and volumes[0]["emptyDir"].get("sizeLimit") == "1Mi"
            and volumes[0]["emptyDir"].get("medium", "") == "", "unsafe memory-lab volume")
    for container in spec["containers"]:
        app = container["name"] == "app"
        memory, request_cpu, limit_cpu = ("64Mi", "50m", "250m") if app else ("32Mi", "10m", "100m")
        require(container["resources"] == {"requests": {"cpu": request_cpu, "memory": memory},
                                           "limits": {"cpu": limit_cpu, "memory": memory}},
                "memory-lab resource bounds changed")
        security = container["securityContext"]
        require(security.get("allowPrivilegeEscalation") is False and not security.get("privileged")
                and security.get("capabilities") == {"drop": ["ALL"]}
                and not any(container.get(key) for key in ("args", "env", "envFrom", "lifecycle",
                                                            "startupProbe", "volumeDevices", "ports")),
                "unsafe memory-lab container")
        if app and liveness:
            require(container.get("livenessProbe") == {
                "httpGet": {"path": "/livez", "port": 8080, "scheme": "HTTP"},
                "initialDelaySeconds": 2, "periodSeconds": 5, "timeoutSeconds": 1,
                "failureThreshold": 3, "successThreshold": 1}
                and container.get("readinessProbe") == {
                    "httpGet": {"path": "/", "port": 8080, "scheme": "HTTP"},
                    "periodSeconds": 1, "timeoutSeconds": 1,
                    "failureThreshold": 1, "successThreshold": 1}, "liveness or readiness probe changed")
        else:
            require(not container.get("livenessProbe") and (not liveness or not container.get("readinessProbe")),
                    "unexpected liveness/witness probe")
        mounts = container["volumeMounts"]
        require(type(mounts) is list and len(mounts) == 1 and mounts[0]["name"] == "control"
                and mounts[0]["mountPath"] == "/control" and mounts[0].get("readOnly", False) is app
                and not any(mounts[0].get(key) for key in ("subPath", "subPathExpr", "mountPropagation")),
                "memory-lab witness mount changed")
        command = container["command"]
        if app:
            require(container["image"] == "python:3.12-alpine" and type(command) is list and len(command) == 4
                    and command[:3] == ["python", "-u", "-c"] and type(command[3]) is str
                    and digest(command[3].encode()) == app_digest,
                    "bounded lab application program changed")
        else:
            require(container["image"] == "busybox:1.36.1" and command == ["sh", "-c", "sleep 3600"],
                    "memory-lab witness program changed")


def memory_spec(spec):
    bounded_spec(spec, "memory-limit")


def phases(scenario):
    return LIVENESS_PHASES if scenario == "liveness" else PHASES


def capture_phase(path, name, uid, scenario="crashloop"):
    require(name in phases(scenario), "unknown phase")
    expected = target(uid, scenario)
    namespace, pod_name, exit_code, termination_reason, *_ = SCENARIOS[scenario]
    memory = scenario == "memory-limit"
    liveness = scenario == "liveness"
    exact_inventory(path, FILES)
    evidence = {filename: read(path / filename) for filename in FILES}
    pod = strict(evidence["observer.json"])
    # Exact object and resourceVersion agreement across independent admin reads
    # sandwiching the observer capture and app-level probe. No RV ordering assumed.
    require(all(canonical(strict(evidence[filename])) == canonical(pod)
                for filename in ("admin-before.json", "admin-after.json")), "independent Pod snapshot changed")
    meta = pod["metadata"]
    require(pod["apiVersion"] == "v1" and pod["kind"] == "Pod"
            and (meta["namespace"], meta["name"], meta["uid"]) == (namespace, pod_name, uid)
            and not meta.get("deletionTimestamp"), "Pod identity mismatch")
    version = rv(meta)
    spec, status = pod["spec"], pod["status"]
    require(spec["restartPolicy"] == "Always" and sorted(c["name"] for c in spec["containers"]) == ["app", "witness"]
            and status["phase"] == "Running", "unexpected Pod spec or phase")
    if memory or liveness:
        bounded_spec(spec, scenario)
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
    backoffs, failed, killed = event_signals(evidence["events.json"], uid, scenario)
    if memory or liveness:
        require(not witness.get("lastState"), "witness has unexpected prior termination")
    if name == "during":
        previous = app["lastState"]["terminated"]
        waiting = (set(app["state"]) == {"waiting"}
                   and app["state"]["waiting"]["reason"] == "CrashLoopBackOff")
        # Kubernetes may expose the current terminated container throughout
        # kubelet backoff. Admit that distinct native OOM signal only for the
        # bounded memory lab, with current AND previous termination identity.
        current_oom = False
        if memory and set(app["state"]) == {"terminated"}:
            current = app["state"]["terminated"]
            prior_id = previous.get("containerID")
            current_oom = (type(current.get("exitCode")) is int and current["exitCode"] == 137
                           and current.get("reason") == "OOMKilled"
                           and bool(app_id) and current.get("containerID") == app_id
                           and type(prior_id) is str and bool(prior_id) and prior_id != app_id)
        require((waiting or current_oom)
                and app["ready"] is False and app_restarts > 0 and type(previous["exitCode"]) is int
                and previous["exitCode"] == exit_code and previous["reason"] == termination_reason and bool(backoffs),
                "missing controlled termination or kubelet BackOff")
        require(evidence["probe.txt"] == (b"sentinel=present\nprobe=unreachable\nlivez=unreachable\n" if liveness else b"sentinel=present\nprobe=unreachable\n"), "fault probe did not fail")
        findings = [{"container": "app", "code": "OOMKilled" if current_oom else "CrashLoopBackOff",
                     "temporal_scope": "current"}]
        state = "SIGNALS_PRESENT"
    else:
        require(running(app) and bool(app_id) and (app_restarts == 0 if name in ("before", "injected") else app_restarts > 0),
                "expected running ready app")
        if name in ("before", "injected"):
            require(not backoffs, "baseline already contains kubelet BackOff")
        expected_probe = b"sentinel=absent\nprobe=ok\n"
        if liveness:
            expected_probe = (b"sentinel=present\nprobe=ok\nlivez=503\n" if name == "injected"
                              else b"sentinel=absent\nprobe=ok\nlivez=200\n")
        require(evidence["probe.txt"] == expected_probe, "healthy probe did not succeed")
        findings, state = [], "UNKNOWN"
    if memory:
        if name == "before":
            require(not app.get("lastState"), "baseline contains historical termination")
            last_oom = None
        else:
            previous = app["lastState"]["terminated"]
            require(type(previous["exitCode"]) is int and previous["exitCode"] == 137
                    and previous["reason"] == "OOMKilled", "no OOMKilled exit 137 history")
            last_oom = 137
            # A recovered, running app must retain only the historical OOM signal;
            # during BackOff the current finding describes the restart delay, not
            # a currently terminated container or verified generic root cause.
            findings.append({"container": "app", "code": "OOMKilled", "temporal_scope": "historical"})
            state = "SIGNALS_PRESENT"

    if liveness:
        last_terminated_id = None
        if name in ("before", "injected"):
            require(not app.get("lastState") and not killed and (name != "before" or not failed),
                    "pre-kill phase already contains restart evidence")
        else:
            previous = app["lastState"]["terminated"]
            require(type(previous["exitCode"]) is int and previous["exitCode"] == 0 and previous["reason"] == "Completed",
                    "liveness app did not terminate cleanly")
            last_terminated_id = previous.get("containerID")
            require(type(last_terminated_id) is str and bool(last_terminated_id)
                    and (name == "during" or last_terminated_id != app_id),
                    "missing or inconsistent terminated app identity")
            require(app_restarts >= 2 and sum(killed.values()) >= app_restarts
                    and sum(failed.values()) >= sum(killed.values()),
                    "missing repeated kubelet liveness failure and Killing evidence")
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
    if memory or liveness:
        image_ids = [app.get("imageID"), witness.get("imageID")]
        require(all(type(value) is str and len(value) <= 512
                    and re.search(r"sha256:[a-f0-9]{64}\Z", value) for value in image_ids),
                "missing immutable bounded-lab image identity")
        observation.update(app_image_id=image_ids[0], witness_image_id=image_ids[1])
    if memory:
        observation.update(memory_limit_bytes=64 * 1024 * 1024, last_oom_exit_code=last_oom,
                           app_state=next(iter(app["state"])))
    if liveness:
        observation.update(liveness_failed_events=failed, liveness_killing_events=killed,
                           liveness_killing_count=sum(killed.values()), last_exit_code=None if name in ("before", "injected") else 0,
                           last_terminated_container_id=last_terminated_id)
    return observation, evidence


def phase(path, name, uid, scenario="crashloop"):
    observation, _ = capture_phase(path, name, uid, scenario)
    return observation


def native_verify(native, uid, observation, evidence, scenario="crashloop"):
    namespace, pod, *_ = SCENARIOS[scenario]
    # The receipt's hashes name this captured byte snapshot, not whatever
    # files happen to exist by the time the independent process opens them.
    with tempfile.TemporaryDirectory(prefix="sre-crashloop-replay-") as directory:
        report_path = Path(directory) / "report.json"
        report_path.write_bytes(evidence["report.json"])
        result = subprocess.run([str(native), "verify-pod-report", "--namespace", namespace, "--pod", pod,
                                 "--uid", uid, "--sha256", observation["sha256"]["observer.json"],
                                 "--report", str(report_path)],
                                input=evidence["observer.json"], capture_output=True, timeout=10)
    require(result.returncode == 0 and result.stdout == b"STRUCTURALLY_LINKED\n", "native replay rejected")


def capture_observations(root, uid, scenario="crashloop"):
    inventory = {p.name for p in root.iterdir()}
    expected_phases = phases(scenario)
    require(not root.is_symlink() and inventory in (set(expected_phases), set(expected_phases) | {"receipt.json"}),
            "unexpected experiment inventory")
    captures = {name: capture_phase(root / name, name, uid, scenario) for name in expected_phases}
    observations = {name: capture[0] for name, capture in captures.items()}
    before, during, after = (observations[name] for name in PHASES)
    require(len({row["resource_version"] for row in (before, during, after)}) == 3
            and len({row["witness_container_id"] for row in observations.values()}) == 1
            and len({row["spec_sha256"] for row in observations.values()}) == 1
            and before["app_container_id"] != after["app_container_id"]
            and before["app_restart_count"] < during["app_restart_count"] <= after["app_restart_count"],
            "no stable-witness restart progression")
    if scenario in ("memory-limit", "liveness"):
        require(after["app_container_id"] != during["app_container_id"], "recovered app did not replace failed container")
        require(all(len({row[key] for row in observations.values()}) == 1
                    for key in ("app_image_id", "witness_image_id")), "bounded-lab image identity changed")
    if scenario == "liveness":
        injected, stable = observations["injected"], observations["stable"]
        require(injected["app_container_id"] == before["app_container_id"]
                and stable["app_container_id"] == after["app_container_id"]
                and stable["app_restart_count"] == after["app_restart_count"]
                and stable["last_terminated_container_id"] == after["last_terminated_container_id"]
                and during["last_terminated_container_id"] not in (before["app_container_id"], after["app_container_id"])
                and after["last_terminated_container_id"] != before["app_container_id"],
                "pre-kill or stable recovery container identity changed")
        for key in ("liveness_failed_events", "liveness_killing_events"):
            require(all(new.get(uid, 0) >= count for old, new in
                        ((injected[key], during[key]), (during[key], after[key]))
                        for uid, count in old.items()) and after[key] == stable[key],
                    "liveness Event history regressed or changed during recovery")
    return observations, {name: capture[1] for name, capture in captures.items()}


def collect_observations(root, uid, scenario="crashloop"):
    observations, _ = capture_observations(root, uid, scenario)
    return observations


def review(root, uid, sha, native, scenario="crashloop"):
    require(re.fullmatch(r"[a-f0-9]{40}", sha) is not None, "invalid expected checkout")
    observations, snapshots = capture_observations(root, uid, scenario)
    for name, observation in observations.items():
        native_verify(native, uid, observation, snapshots[name], scenario)
    # Detect persistent changes during replay before emitting a receipt. The
    # native check above still uses captured bytes even if a change is transient.
    for name, evidence in snapshots.items():
        path = root / name
        exact_inventory(path, FILES)
        require(all(read(path / filename) == raw for filename, raw in evidence.items()),
                "evidence changed during replay")
    _, _, _, _, schema, verdict = SCENARIOS[scenario]
    receipt = {"schema_version": schema, "git_sha": sha, "target": target(uid, scenario),
               "observations": observations, "verdict": verdict,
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
    parser.add_argument("--phase", choices=LIVENESS_PHASES)
    parser.add_argument("--scenario", choices=SCENARIOS, default="crashloop")
    parser.add_argument("--expected-sha")
    parser.add_argument("--native", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "phase":
            require(args.phase is not None, "phase required")
            result = phase(args.directory, args.phase, args.uid, args.scenario)
        else:
            require(args.expected_sha is not None and args.native is not None, "exact SHA and native verifier required")
            result = review(args.directory, args.uid, args.expected_sha, args.native.resolve(strict=True), args.scenario)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError, RecursionError, subprocess.SubprocessError) as exc:
        print("UNKNOWN: lifecycle lab evidence rejected: " + str(exc), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
