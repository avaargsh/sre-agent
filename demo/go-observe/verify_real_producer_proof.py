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
from verify_alert_rca import require, reject_constant, unique, verify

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


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)


def verify_proof(proof, native, expected_sha):
    require(private_dir(proof))
    require(set(p.name for p in proof.iterdir()) == FILES | {"manifest.json"})
    manifest = parse(read_private(proof / "manifest.json", MAX_BYTES))
    require(manifest["schema_version"] == "sre.real-producer-lab/v1"
            and manifest["status"] == "PASS" and manifest["git_sha"] == expected_sha
            and re.fullmatch(r"[0-9a-f]{40}", expected_sha)
            and manifest["fault"] == "local scrape target HTTP 503"
            and manifest["http_statuses"] == [200, 503, 200]
            and manifest["prometheus_up"] == [1, 0, 1]
            and all(manifest[key] is True for key in ("real_alertmanager", "real_prometheus", "synthetic_kubernetes"))
            and all(manifest[key] is False for key in ("source_authenticated", "root_cause_verified", "production_recovery_verified", "execution_authorized")))
    require(set(manifest["files"]) == FILES)
    raw = {name: read_private(proof / name, MAX_BYTES) for name in FILES}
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
            and alert["alerts"][0]["startsAt"] == am[0]["startsAt"]
            and alert["alerts"][0]["annotations"] == am[0]["annotations"] == firing[0]["annotations"])
    key = sha((sha(raw["alert.json"]) + ":" + sha(raw["plan.json"])).encode("ascii"))
    worker = data["worker-receipt.json"]
    require(worker["schema_version"] == "sre.alert-worker/v1" and worker["status"] == "REVIEWED"
            and worker["delivery_sha256"] == manifest["delivery_sha256"] == key
            and worker["files"] == {name: sha(raw[name]) for name in WORKER}
            and all(worker[name] is False for name in ("source_authenticated", "root_cause_verified", "recovery_verified", "execution_authorized")))
    bundle, review, report = (data[name] for name in ("evidence.json", "review.json", "rca.json"))
    metrics = [item["attributes"] for item in bundle["evidence"] if item["source"] == "prometheus"]
    require(len(metrics) == 1 and metrics[0]["promql"] == QUERY)
    samples = parse(metrics[0]["samples_json"])
    require(len(samples) == 1 and samples[0]["metric"] == {} and samples[0]["value"] == "0"
            and type(samples[0]["timestamp"]) in (int, float)
            and times[1] <= samples[0]["timestamp"] <= times[2])
    verify(bundle, review, report)

    # Re-run the native offline verifier rather than trusting a self-hashed
    # review receipt. All arguments are operator-fixed; no source endpoint.
    args = [str(native), "verify-alert-evidence", "--alert-file", str(proof / "alert.json"),
            "--plan", str(proof / "plan.json"), "--bundle", str(proof / "evidence.json"),
            "--expected-query", QUERY]
    for name, value in TARGET.items():
        args.extend(["--" + name, value])
    result = subprocess.run(args, check=True, capture_output=True, timeout=15)
    require(parse(result.stdout) == review)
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
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        print("UNKNOWN: real producer lab proof rejected", file=sys.stderr)
        return 3
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
