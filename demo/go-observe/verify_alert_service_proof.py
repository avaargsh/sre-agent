#!/usr/bin/env python3
"""Offline lab checker for alert-linked Service/EndpointSlice target evidence."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from verify_alert_ownership_proof import FLAGS, bounded, verify_ownership
from verify_real_producer_proof import QUERY, TARGET, parse, require, sha

RBAC = {"base_service_get": 403, "base_slice_list": 403, "service_get": 200,
        "slice_list": 200, "service_patch": 403, "slice_patch": 403,
        "slice_get": 403, "cross_namespace": 403, "secrets": 403}


def verify_service(parent, ownership, proof, native, expected_sha):
    previous = verify_ownership(parent, ownership, native, expected_sha)
    files = {name: bounded(proof / name) for name in ("service-topology.json", "service.json", "endpoint-slices.json", "rbac.json")}
    manifest = parse(bounded(proof / "manifest.json"))
    require(set(p.name for p in proof.iterdir()) == {*files, "manifest.json"})
    require(set(manifest) == {"schema_version", "status", "git_sha", "ownership_manifest_sha256", "service_uid",
                              "files", "synthetic_workload_fixture", *FLAGS}
            and manifest["schema_version"] == "sre.alert-service-lab/v1" and manifest["status"] == "PASS"
            and manifest["git_sha"] == expected_sha and manifest["synthetic_workload_fixture"] is True
            and manifest["ownership_manifest_sha256"] == sha(bounded(ownership / "manifest.json"))
            and manifest["files"] == {name: sha(raw) for name, raw in files.items()}
            and all(manifest[k] is False for k in FLAGS) and parse(files["rbac.json"]) == RBAC)
    report, svc, slices = (parse(files[n]) for n in ("service-topology.json", "service.json", "endpoint-slices.json"))
    meta, spec = svc["metadata"], svc["spec"]
    require(report["target"] == {"namespace": TARGET["namespace"], "name": "checkout-api", "uid": manifest["service_uid"]}
            and svc["apiVersion"] == "v1" and svc["kind"] == "Service"
            and meta["uid"] == manifest["service_uid"] and meta["namespace"] == TARGET["namespace"]
            and meta["name"] == "checkout-api" and spec["type"] == "ClusterIP"
            and spec["selector"] == {"app": "checkout-api"} and spec["ipFamilies"] == ["IPv4"]
            and len(spec["ports"]) == 1 and spec["ports"][0]["targetPort"] == 8080
            and report["service_resource_version"] == meta["resourceVersion"]
            and report["endpoint_slice_list_resource_version"] == slices["metadata"]["resourceVersion"]
            and report["service_sha256"] == sha(files["service.json"])
            and report["endpoint_slices_sha256"] == sha(files["endpoint-slices.json"]))
    args = [str(native), "verify-alert-service-topology", "--alert-file", str(parent / "alert.json"),
            "--plan", str(parent / "plan.json"), "--bundle", str(parent / "evidence.json"),
            "--followup", str(parent / "readiness-followup.json"), "--ownership", str(ownership / "ownership.json"),
            "--service-topology", str(proof / "service-topology.json"), "--service", "checkout-api",
            "--service-uid", manifest["service_uid"], "--expected-target-port", "8080",
            "--expected-selector", "app=checkout-api", "--expected-query", QUERY]
    for name, value in TARGET.items():
        args.extend(["--" + name, value])
    require(subprocess.run(args, check=True, capture_output=True, timeout=15).stdout == files["service-topology.json"])
    pods = [parse(bounded(ownership / f"pod-{i}.json")) for i in range(previous["chains"])]
    by_uid = {p["metadata"]["uid"]: p for p in pods}
    links = {}
    require(slices["kind"] == "EndpointSliceList" and slices["apiVersion"] == "discovery.k8s.io/v1"
            and not slices["metadata"].get("continue"))
    for item in slices["items"]:
        m = item["metadata"]
        require(m["namespace"] == TARGET["namespace"] and m["labels"]["kubernetes.io/service-name"] == "checkout-api"
                and item["addressType"] == "IPv4" and len(item["ports"]) == 1
                and item["ports"][0] == {"name": "http", "protocol": "TCP", "port": 8080})
        owners = m["ownerReferences"]
        require(len(owners) == 1 and all(owners[0][k] == v for k, v in
                 {"apiVersion": "v1", "kind": "Service", "name": "checkout-api", "uid": manifest["service_uid"], "controller": True}.items()))
        for endpoint in item["endpoints"]:
            ref = endpoint["targetRef"]
            pod = by_uid[ref["uid"]]
            pm, ps = pod["metadata"], pod["status"]
            require(ref["kind"] == "Pod" and ref["namespace"] == pm["namespace"] and ref["name"] == pm["name"]
                    and ref["uid"] not in links and endpoint["addresses"] == [ps["podIP"]]
                    and ps["podIPs"] == [{"ip": ps["podIP"]}] and endpoint["conditions"]["ready"] is False
                    and [c["status"] for c in ps["conditions"] if c["type"] == "Ready"] == ["False"])
            links[ref["uid"]] = {"slice_name": m["name"], "slice_uid": m["uid"], "slice_resource_version": m["resourceVersion"],
                                 "pod_name": pm["name"], "pod_uid": pm["uid"], "pod_resource_version": pm["resourceVersion"],
                                 "address_sha256": sha(ps["podIP"].encode()), "ready": False}
    require(len(links) == previous["chains"] and report["links"] == [links[p["metadata"]["uid"]] for p in pods]
            and report["ready_endpoints"] == 0)
    return {"schema_version": "sre.alert-service-lab-review/v1", "status": "STRUCTURALLY_LINKED",
            "git_sha": expected_sha, "links": len(links), "production_eligible": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("parent", "ownership", "proof", "native-cli"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-sha", required=True)
    args = parser.parse_args()
    try:
        result = verify_service(args.parent.absolute(), args.ownership.absolute(), args.proof.absolute(),
                                args.native_cli.absolute(), args.expected_sha)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        print("UNKNOWN: Service topology lab proof rejected", file=sys.stderr)
        return 3
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
