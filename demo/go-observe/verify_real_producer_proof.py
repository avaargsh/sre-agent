#!/usr/bin/env python3
"""Offline consistency check for the real local producer lab; not an attestation."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import sys

from alert_webhook import read_private, private_dir
from verify_alert_rca import require, reject_constant, unique, verify, WORKER_SCHEMAS, TOPOLOGY_WORKER, FOLLOWUP_WORKER, FOLLOWUP_FILE, check_followup, utc_nanoseconds

MAX_BYTES = 16 << 20
QUERY = 'max(up{job="checkout-lab"})'
TARGET = {"cluster": "lab-a", "namespace": "golden-demo", "deployment": "checkout-api"}
ALERT = "CheckoutScrapeFailed"
WORKER = {"alert.json", "plan.json", "evidence.json", "review.json", "rca.json"}
FILES = WORKER | {
    "worker-receipt.json", "healthy-query.json", "healthy-alerts.json", "fault-query.json",
    "firing-alerts.json", "alertmanager-firing.json", "recovered-query.json",
    "resolved-alerts.json", "alertmanager-resolved.json",
}


KUBE_FILES = {"rbac.json"} | {f"{phase}-{kind}.json"
                                 for phase in ("before", "fault", "after")
                                 for kind in ("deployment", "pods")}


def verify_kube(data, manifest, bundle):
    mode = manifest["scenario"]
    require(mode in ("scale-zero", "readiness"))
    require(data["rbac.json"] == {"anonymous": 401, "cross_namespace": 403, "list_pods": 200,
                                 "read_deployment": 200, "read_secrets": 403, "scale_write": 403})
    uid, last_rv, last_generation = None, 0, None
    identities = []
    for phase, ready in zip(("before", "fault", "after"), (2, 0, 2), strict=True):
        dep, pods = data[f"{phase}-deployment.json"], data[f"{phase}-pods.json"]
        desired = 0 if mode == "scale-zero" and phase == "fault" else 2
        meta, status = dep["metadata"], dep["status"]
        require(dep["kind"] == "Deployment" and dep["apiVersion"] == "apps/v1"
                and meta["name"] == TARGET["deployment"] and meta["namespace"] == TARGET["namespace"]
                and dep["spec"]["selector"]["matchLabels"] == {"app": TARGET["deployment"]}
                and dep["spec"]["replicas"] == desired and status.get("replicas", 0) == desired
                and status.get("readyReplicas", 0) == ready and status.get("availableReplicas", 0) == ready
                and status["observedGeneration"] == meta["generation"])
        require(isinstance(meta["uid"], str) and bool(meta["uid"]) and (uid is None or uid == meta["uid"]))
        uid = meta["uid"]
        rv = int(meta["resourceVersion"])
        generation = meta["generation"]
        require(rv > last_rv and (last_generation is None or generation == last_generation + (mode == "scale-zero")))
        last_rv, last_generation = rv, generation
        require(pods["kind"] == "PodList" and pods["apiVersion"] == "v1" and not pods["metadata"].get("continue")
                and len(pods["items"]) == desired)
        projection = []
        for pod in pods["items"]:
            pm, ps = pod["metadata"], pod["status"]
            require(pm["namespace"] == TARGET["namespace"] and pm["labels"]["app"] == TARGET["deployment"]
                    and pm["uid"] and pm["name"] and ps["phase"] == "Running")
            require([c["status"] for c in ps["conditions"] if c["type"] == "Ready"] == ["True" if ready else "False"])
            projection.append({"uid": pm["uid"], "name": pm["name"], "phase": ps["phase"]})
        ids = {v["uid"] for v in projection}
        require(len(ids) == desired and len({v["name"] for v in projection}) == desired)
        identities.append(ids)
        if phase == "fault":
            attrs = [item["attributes"] for item in bundle["evidence"] if item["source"] == "kubernetes"]
            require(len(attrs) == 1)
            a = attrs[0]
            require(a["uid"] == uid and a["resource_version"] == meta["resourceVersion"]
                    and a["desired_replicas"] == str(desired) and a["ready_replicas"] == str(ready)
                    and a["generation"] == a["observed_generation"] == str(generation)
                    and sorted(parse(a["pods_json"]), key=lambda p: p["uid"]) == sorted(projection, key=lambda p: p["uid"]))
    if mode == "scale-zero":
        require(identities[0].isdisjoint(identities[2]))
    else:
        require(identities[0] == identities[1] == identities[2])


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)


def utc_stamp(value):
    # Alertmanager's v2 API emits fixed milliseconds, but webhook Go
    # encoding may omit trailing fractional zeros. Preserve nanoseconds.
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z", value)
    require(match is not None)
    return match.group(1), (match.group(2) or "").ljust(9, "0")


def verify_proof(proof, native, expected_sha):
    require(private_dir(proof))
    manifest = parse(read_private(proof / "manifest.json", MAX_BYTES))
    require(manifest["schema_version"] in ("sre.real-producer-lab/v1", "sre.real-producer-lab/v2", "sre.real-producer-lab/v3"))
    followup = manifest["schema_version"] == "sre.real-producer-lab/v3"
    kube = manifest["schema_version"] != "sre.real-producer-lab/v1"
    worker_files = WORKER | {FOLLOWUP_FILE} if followup else WORKER
    files = FILES | KUBE_FILES if kube else FILES
    if followup:
        require(manifest["scenario"] == "readiness")
        files = files | {FOLLOWUP_FILE}
    require(set(p.name for p in proof.iterdir()) == files | {"manifest.json"})
    if kube:
        require(manifest["synthetic_kubernetes"] is False and manifest["synthetic_workload_fixture"] is True
                and manifest["kubernetes_control_plane"] is True
                and manifest["kubelet"] is False and manifest["controller_manager"] is False)
        require(all(re.fullmatch(r"[0-9a-f]{64}", manifest["binaries"][name]["sha256"])
                    for name in ("kube_apiserver", "etcd", "kubectl")))
    else:
        require(manifest["synthetic_kubernetes"] is True)
    require(manifest["status"] == "PASS" and manifest["git_sha"] == expected_sha
            and re.fullmatch(r"[0-9a-f]{40}", expected_sha)
            and manifest["fault"] == "local scrape target HTTP 503"
            and manifest["http_statuses"] == [200, 503, 200]
            and manifest["prometheus_up"] == [1, 0, 1]
            and all(manifest[key] is True for key in ("real_alertmanager", "real_prometheus"))
            and all(manifest[key] is False for key in ("source_authenticated", "root_cause_verified", "production_recovery_verified", "execution_authorized")))
    require(set(manifest["files"]) == files)
    raw = {name: read_private(proof / name, MAX_BYTES) for name in files}
    require(all(sha(data) == manifest["files"][name] for name, data in raw.items()))
    with native.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == manifest["binaries"]["native_cli"]["sha256"])
    data = {name: parse(value) for name, value in raw.items()}

    times = []
    for name, value in (("healthy-query.json", "1"), ("fault-query.json", "0"), ("recovered-query.json", "1")):
        obj = data[name]
        require(obj["status"] == "success" and obj["data"]["resultType"] == "vector")
        samples = obj["data"]["result"]
        require(len(samples) == 1 and samples[0]["metric"] == {} and len(samples[0]["value"]) == 2 and samples[0]["value"][1] == value)
        stamp = samples[0]["value"][0]
        require(type(stamp) in (int, float) and math.isfinite(stamp) and stamp > 0)
        times.append(stamp)
    require(times[0] < times[1] < times[2])
    def prom_alerts(name):
        obj = data[name]
        require(obj["status"] == "success")
        return obj["data"]["alerts"]

    require(prom_alerts("healthy-alerts.json") == prom_alerts("resolved-alerts.json") == [])
    firing = prom_alerts("firing-alerts.json")
    require(len(firing) == 1 and firing[0]["state"] == "firing")
    labels = firing[0]["labels"]
    require(labels["alertname"] == ALERT and labels["job"] == "checkout-lab"
            and all(labels[key] == value for key, value in TARGET.items()))
    am = data["alertmanager-firing.json"]
    require(len(am) == 1 and am[0]["status"]["state"] == "active" and am[0]["labels"] == labels)
    require(not any(item["labels"]["alertname"] == ALERT and item["status"]["state"] == "active"
                    for item in data["alertmanager-resolved.json"]))
    alert = data["alert.json"]
    require(alert["version"] == "4" and alert["status"] == "firing" and alert["receiver"] == "sre-native"
            and type(alert["truncatedAlerts"]) is int and alert["truncatedAlerts"] == 0
            and alert["commonLabels"] == labels and len(alert["alerts"]) == 1
            and alert["alerts"][0]["labels"] == labels and alert["alerts"][0]["fingerprint"] == am[0]["fingerprint"]
            and utc_stamp(alert["alerts"][0]["startsAt"]) == utc_stamp(am[0]["startsAt"])
            and alert["alerts"][0]["annotations"] == am[0]["annotations"] == firing[0]["annotations"])
    key = sha((sha(raw["alert.json"]) + ":" + sha(raw["plan.json"])).encode("ascii"))
    worker = data["worker-receipt.json"]
    require(worker["schema_version"] in WORKER_SCHEMAS and worker["schema_version"] != TOPOLOGY_WORKER and (worker["schema_version"] == FOLLOWUP_WORKER) == followup and worker["status"] == "REVIEWED"
            and worker["delivery_sha256"] == manifest["delivery_sha256"] == key
            and worker["files"] == {name: sha(raw[name]) for name in worker_files}
            and all(worker[name] is False for name in ("source_authenticated", "root_cause_verified", "recovery_verified", "execution_authorized")))
    bundle, review, report = (data[name] for name in ("evidence.json", "review.json", "rca.json"))
    metrics = [item["attributes"] for item in bundle["evidence"] if item["source"] == "prometheus"]
    require(len(metrics) == 1 and metrics[0]["promql"] == QUERY)
    samples = parse(metrics[0]["samples_json"])
    require(len(samples) == 1 and samples[0]["metric"] == {} and samples[0]["value"] == "0"
            and type(samples[0]["timestamp"]) in (int, float)
            and times[1] <= samples[0]["timestamp"] <= times[2])
    verify(bundle, review, report, worker_schema=worker["schema_version"])
    if kube:
        verify_kube(data, manifest, bundle)

    # Re-run the native offline verifier rather than trusting a self-hashed
    # review receipt. All arguments are operator-fixed; no source endpoint.
    args = [str(native), "verify-alert-evidence", "--alert-file", str(proof / "alert.json"),
            "--plan", str(proof / "plan.json"), "--bundle", str(proof / "evidence.json"),
            "--expected-query", QUERY]
    for name, value in TARGET.items():
        args.extend(["--" + name, value])
    result = subprocess.run(args, check=True, capture_output=True, timeout=15)
    require(parse(result.stdout) == review)
    if followup:
        observed = data[FOLLOWUP_FILE]
        check_followup(bundle, observed)
        require(utc_nanoseconds(observed["observed_at"]) <= int(times[2] * 1_000_000_000))
        # Independent admin fixture snapshot binds actual Ready conditions and
        # resource versions, not just the first-round projected Pod phase.
        fault_pods = {p["metadata"]["uid"]: p for p in data["fault-pods.json"]["items"]}
        for item in observed["pods"]:
            source = fault_pods[item["uid"]]
            require(item["name"] == source["metadata"]["name"]
                    and item["resource_version"] == source["metadata"]["resourceVersion"]
                    and item["phase"] == source["status"]["phase"]
                    and [c["status"] for c in source["status"]["conditions"] if c["type"] == "Ready"] == [item["ready_condition"]])
        followup_args = [args[0], "verify-alert-readiness-followup", *args[2:], "--followup", str(proof / FOLLOWUP_FILE)]
        require(subprocess.run(followup_args, check=True, capture_output=True, timeout=15).stdout == raw[FOLLOWUP_FILE])
    return {"schema_version": "sre.real-producer-review/v1", "status": "STRUCTURALLY_LINKED",
            "git_sha": expected_sha, "delivery_sha256": key, "production_eligible": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proof", type=Path, required=True)
    parser.add_argument("--native-cli", type=Path, required=True)
    parser.add_argument("--expected-sha", required=True)
    args = parser.parse_args()
    try:
        result = verify_proof(args.proof.absolute(), args.native_cli.absolute(), args.expected_sha)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        print("UNKNOWN: real producer lab proof rejected", file=sys.stderr)
        return 3
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
