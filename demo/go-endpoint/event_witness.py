#!/usr/bin/env python3
"""Disposable readiness lab Event supplement, never a causal or freshness verdict.

Capture before and during the existing admin-only readiness experiment. The
Event reader has no Pod access; Pod identity comes from the independent witness.
A new/increased kubelet readiness warning is corroboration, not proof of when
the underlying failure occurred. Raw Event messages remain private.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

from check_replay import read_bounded
from readiness_witness import snapshot, verify as verify_readiness
from verify_capture import require, strict_json

NAMESPACE = "golden-demo"
MAX_RAW = 2 << 20
MAX_EVENTS = 128
PHASES = ("before", "during")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def event_list(raw, name, uid):
    require(0 < len(raw) <= MAX_RAW, "invalid EventList size")
    root = strict_json(raw.decode("utf-8"))
    require(type(root) is dict and root.get("apiVersion") == "v1" and root.get("kind") == "EventList",
            "expected core/v1 EventList")
    meta = root["metadata"]
    rv = meta.get("resourceVersion")
    require(type(rv) is str and rv not in ("", "0") and len(rv.encode()) <= 256
            and meta.get("continue", "") == "" and type(meta.get("remainingItemCount", 0)) is int
            and meta.get("remainingItemCount", 0) == 0, "invalid or partial EventList")
    items = root.get("items")
    require(type(items) is list and len(items) <= MAX_EVENTS, "invalid Event membership")
    seen = set()
    for row in items:
        em, ref = row["metadata"], row["involvedObject"]
        event_uid = em.get("uid")
        require(type(event_uid) is str and bool(event_uid) and event_uid not in seen
                and em.get("namespace") == NAMESPACE and ref.get("apiVersion") == "v1"
                and ref.get("kind") == "Pod" and ref.get("namespace") == NAMESPACE
                and ref.get("name") == name and ref.get("uid") == uid,
                "Event not bound to expected Pod")
        seen.add(event_uid)
    return root, rv


def sources(raw, admin, name, uid):
    observed, rv = event_list(raw, name, uid)
    independent, admin_rv = event_list(admin, name, uid)
    # Compare decoded JSON with exact types, allowing kubectl formatting only.
    require(rv == admin_rv and canonical(observed) == canonical(independent),
            "independent exact-resourceVersion EventList differs")
    return observed["items"], rv


def readiness_count(row):
    source = row.get("source", {})
    reporters = {v for v in (source.get("component"), row.get("reportingComponent")) if v}
    if (reporters != {"kubelet"} or row.get("reason") != "Unhealthy" or row.get("type") != "Warning"
            or row["involvedObject"].get("fieldPath") != "spec.containers{checkout}"
            or not isinstance(row.get("message"), str) or not row["message"].startswith("Readiness probe failed:")):
        return None
    series = row.get("series")
    count = series["count"] if series is not None else row.get("count", 1)
    require(type(count) is int and 0 < count <= 2**31 - 1, "invalid Event occurrence counter")
    return count


def advance(before, during):
    old = {row["metadata"]["uid"]: row for row in before}
    changes = []
    for row in during:
        uid = row["metadata"]["uid"]
        count = readiness_count(row)
        if count is None:
            continue
        prior = 0 if uid not in old else readiness_count(old[uid])
        if prior is not None and count > prior:
            changes.append({"event_uid": uid, "before_count": prior, "during_count": count})
    return sorted(changes, key=lambda row: row["event_uid"])


def call(args, raw=None):
    result = subprocess.run(list(map(str, args)), input=raw, capture_output=True, timeout=35)
    require(result.returncode == 0 and 0 < len(result.stdout) <= MAX_RAW, "bounded command rejected")
    return result.stdout


def native_report(native, raw, name, uid):
    return call([native, "replay-events", "--namespace", NAMESPACE, "--pod", name,
                 "--uid", uid, "--sha256", digest(raw)], raw)


def members(parent, phase):
    _, pods = snapshot(parent, phase)
    return [(name, pods[name][0]) for name in sorted(pods)]


def phase_rows(parent, directory, phase, native):
    pods = members(parent, phase)
    expected = {f"pod-{i}.{suffix}" for i in range(len(pods))
                for suffix in ("raw.json", "admin.json", "report.json")}
    require(not directory.is_symlink() and set(p.name for p in directory.iterdir()) == expected,
            "incomplete or unexpected phase inventory")
    rows = []
    for i, (name, uid) in enumerate(pods):
        raw, admin, report = (read_bounded(directory / f"pod-{i}.{suffix}", MAX_RAW)
                              for suffix in ("raw.json", "admin.json", "report.json"))
        items, rv = sources(raw, admin, name, uid)
        require(report == native_report(native, raw, name, uid), "native Event replay mismatch")
        rows.append((items, {"pod_name": name, "pod_uid": uid, "resource_version": rv,
                             "raw_sha256": digest(raw), "admin_sha256": digest(admin),
                             "report_sha256": digest(report)}))
    return rows


def collect(parent, root, phase, native, api, ca, token):
    require(phase in PHASES and not root.is_symlink(), "invalid phase or proof root")
    final = root / phase
    require(not os.path.lexists(final), "phase already exists")
    pods = members(parent, phase)
    require(api.startswith("https://"), "Event reader requires HTTPS")
    if phase == "during":
        require(snapshot(parent, "before") == snapshot(parent, "during"), "Pod identity changed")
        before = phase_rows(parent, root / "before", "before", native)
    for attempt in range(20 if phase == "during" else 1):
        with tempfile.TemporaryDirectory(prefix=".candidate-", dir=root) as temp:
            candidate = Path(temp)
            for i, (name, uid) in enumerate(pods):
                require(re.fullmatch(r"[A-Za-z0-9._-]{1,128}", uid) is not None, "invalid Pod UID")
                raw = call([native, "capture-events", "--namespace", NAMESPACE, "--pod", name, "--uid", uid,
                            "--kube-api", api, "--ca-file", ca, "--kube-token-file", token])
                _, rv = event_list(raw, name, uid)
                query = urlencode({"fieldSelector": "involvedObject.uid=" + uid, "limit": MAX_EVENTS,
                                   "resourceVersion": rv, "resourceVersionMatch": "Exact"})
                admin = call(["kubectl", "--request-timeout=15s", "get", "--raw", f"/api/v1/namespaces/{NAMESPACE}/events?{query}"])
                sources(raw, admin, name, uid)
                report = native_report(native, raw, name, uid)
                for suffix, data in (("raw.json", raw), ("admin.json", admin), ("report.json", report)):
                    with (candidate / f"pod-{i}.{suffix}").open("xb") as stream:
                        stream.write(data)
                    (candidate / f"pod-{i}.{suffix}").chmod(0o600)
            rows = phase_rows(parent, candidate, phase, native)
            if phase == "before" or all(a[1]["resource_version"] != b[1]["resource_version"] and advance(a[0], b[0])
                                      for a, b in zip(before, rows)):
                # Publish a complete private phase only; no overwriting.
                require(not os.path.lexists(final), "phase already exists")
                candidate.rename(final)
                return
        if attempt != 19:
            time.sleep(2)
    raise ValueError("no new/increased readiness warning for each stable Pod within bounded polling")


def review(parent, root, native):
    verify_readiness(parent)
    require(not root.is_symlink() and set(p.name for p in root.iterdir()) in
            ({"before", "during"}, {"before", "during", "receipt.json"}), "unexpected evidence inventory")
    before, during = [phase_rows(parent, root / p, p, native) for p in PHASES]
    pods = []
    for a, b in zip(before, during):
        changes = advance(a[0], b[0])
        require(a[1]["resource_version"] != b[1]["resource_version"] and bool(changes),
                "no new/increased readiness warning at a different list version")
        pods.append({"pod_name": a[1]["pod_name"], "pod_uid": a[1]["pod_uid"],
                     "before": a[1], "during": b[1], "readiness_warnings": changes})
    parent_files = {f"{phase}-{suffix}": digest(read_bounded(parent / f"{phase}-{suffix}", MAX_RAW))
                    for phase in ("before", "during", "after")
                    for suffix in ("deployment.json", "pods.json", "health.txt")}
    return {"schema_version": "sre.endpoint-readiness-event-witness/v1", "status": "STRUCTURALLY_LINKED",
            "parent_files": parent_files, "pods": pods,
            "limitation": "New or increased reported kubelet readiness warning between retained samples; not authenticated occurrence timing, root cause or recovery.",
            "source_authenticated": False, "event_freshness_verified": False, "root_cause_verified": False,
            "recovery_verified": False, "execution_authorized": False, "production_eligible": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode in ("capture", "review"):
        p = sub.add_parser(mode)
        p.add_argument("--parent", required=True, type=Path)
        p.add_argument("--event-proof", required=True, type=Path)
        p.add_argument("--native-cli", required=True)
        if mode == "capture":
            p.add_argument("--phase", required=True, choices=PHASES)
            p.add_argument("--kube-api", required=True)
            p.add_argument("--ca-file", required=True)
            p.add_argument("--kube-token-file", required=True)
    args = parser.parse_args()
    try:
        if args.mode == "capture":
            collect(args.parent, args.event_proof, args.phase, args.native_cli,
                    args.kube_api, args.ca_file, args.kube_token_file)
        else:
            print(json.dumps(review(args.parent, args.event_proof, args.native_cli), sort_keys=True, indent=2))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        print("UNKNOWN: readiness Event witness rejected", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
