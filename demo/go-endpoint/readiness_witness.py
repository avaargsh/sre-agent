#!/usr/bin/env python3
"""Validate lab-admin snapshots of a stable, running but NotReady workload.

This witnesses the injected lab mechanism; it never grants authority or
upgrades the source-only EndpointSlice observation into production causality.
"""
import json
from pathlib import Path
import re
import sys

from check_replay import read_bounded
from verify_capture import require, strict_json

BLOCK = "/tmp/sre-endpoint-readiness-block"
PROBE = [
    "python", "-c",
    "import os, sys, urllib.request; "
    f"sys.exit(0 if not os.path.exists({BLOCK!r}) and "
    "urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=1).status == 200 else 1)",
]
PHASES = ("before", "during", "after")
MAX_SOURCE = 2 << 20


def load(path, kind, version):
    obj = strict_json(read_bounded(path, MAX_SOURCE).decode("utf-8"))
    require(type(obj) is dict and obj.get("kind") == kind and obj.get("apiVersion") == version,
            "unexpected Kubernetes source")
    require(type(obj.get("metadata")) is dict, "missing metadata")
    rv = obj["metadata"].get("resourceVersion")
    require(type(rv) is str and rv not in ("", "0") and len(rv.encode("utf-8")) <= 256,
            "invalid resourceVersion")
    return obj


def exact_int(value, expected):
    return type(value) is int and value == expected


def identity(obj):
    meta = obj["metadata"]
    require(meta.get("namespace") == "golden-demo" and not meta.get("deletionTimestamp"),
            "wrong namespace or terminating resource")
    name, uid = meta.get("name"), meta.get("uid")
    require(type(name) is str and len(name) <= 253 and re.fullmatch(r"[a-z0-9]([-a-z0-9.]*[a-z0-9])?", name)
            and type(uid) is str and bool(uid), "invalid resource identity")
    return name, uid


def checkout_probe(spec):
    matches = [c for c in spec["containers"] if c.get("name") == "checkout"]
    require(len(matches) == 1 and matches[0]["readinessProbe"]["exec"]["command"] == PROBE,
            "unexpected checkout readiness probe")


def snapshot(directory, phase):
    require(phase in PHASES, "invalid phase")
    ready = phase != "during"
    deployment = load(directory / f"{phase}-deployment.json", "Deployment", "apps/v1")
    name, deploy_uid = identity(deployment)
    meta, spec, status = deployment["metadata"], deployment["spec"], deployment["status"]
    generation = meta.get("generation")
    require(name == "checkout-api" and type(generation) is int and generation > 0
            and exact_int(status.get("observedGeneration"), generation), "deployment not reconciled")
    require(exact_int(spec.get("replicas"), 2) and exact_int(status.get("replicas"), 2)
            and exact_int(status.get("updatedReplicas"), 2)
            and exact_int(status.get("readyReplicas", 0), 2 if ready else 0)
            and exact_int(status.get("availableReplicas", 0), 2 if ready else 0),
            "deployment must retain two replicas with expected readiness")
    require(spec["selector"]["matchLabels"] == {"app": "checkout-api"}, "unexpected selector")
    checkout_probe(spec["template"]["spec"])
    pods = load(directory / f"{phase}-pods.json", "PodList", "v1")
    m = pods["metadata"]
    require(m.get("continue", "") == "" and exact_int(m.get("remainingItemCount", 0), 0),
            "incomplete PodList")
    require(type(pods.get("items")) is list and len(pods["items"]) == 2, "expected exactly two Pods")
    members = {}
    for pod in pods["items"]:
        pod_name, uid = identity(pod)
        require(pod_name not in members and uid not in {v[0] for v in members.values()},
                "duplicate Pod identity")
        pmeta, pstatus = pod["metadata"], pod["status"]
        require(pmeta["labels"].get("app") == "checkout-api" and pstatus.get("phase") == "Running",
                "Pod is not a running checkout replica")
        owners = [r for r in pmeta["ownerReferences"] if r.get("controller") is True]
        require(len(owners) == 1 and owners[0].get("kind") == "ReplicaSet"
                and type(owners[0].get("uid")) is str and bool(owners[0]["uid"]),
                "invalid Pod controller")
        checkout_probe(pod["spec"])
        condition = [c for c in pstatus["conditions"] if c.get("type") == "Ready"]
        require(len(condition) == 1 and condition[0].get("status") == ("True" if ready else "False"),
                "unexpected Pod readiness")
        containers = [c for c in pstatus["containerStatuses"] if c.get("name") == "checkout"]
        require(len(containers) == 1, "missing checkout container status")
        c = containers[0]
        restarts = c.get("restartCount")
        require(c.get("ready") is ready and type(restarts) is int and restarts >= 0
                and type(c["state"].get("running")) is dict
                and type(c.get("containerID")) is str and bool(c["containerID"]),
                "checkout container not in expected running state")
        members[pod_name] = (uid, owners[0]["uid"], c["containerID"], restarts)
    return (deploy_uid, generation), members


def verify(directory):
    baseline = None
    for phase in PHASES:
        state = snapshot(directory, phase)
        if baseline is None:
            baseline = state
        require(state == baseline, "deployment or Pod/container identity changed")
        health = read_bounded(directory / f"{phase}-health.txt", 4096).decode("ascii")
        blocked = int(phase == "during")
        expected = "".join(f"{name} 200 {blocked}\n" for name in sorted(state[1]))
        require(health == expected, "direct in-Pod health check missing or failed")


def main(args):
    try:
        if args == ["patch"]:
            print(json.dumps([{"op": "replace",
                               "path": "/spec/template/spec/containers/0/readinessProbe",
                               "value": {"exec": {"command": PROBE}, "periodSeconds": 2,
                                         "timeoutSeconds": 3}}]))
        elif len(args) == 3 and args[0] == "names":
            _, members = snapshot(Path(args[1]), args[2])
            print("\n".join(sorted(members)))
        elif len(args) == 2 and args[0] == "verify":
            verify(Path(args[1]))
            print("PASS: stable running replicas lost readiness and recovered in lab evidence")
        else:
            return 2
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        print("UNKNOWN: invalid or divergent readiness lab evidence", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
