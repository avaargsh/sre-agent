#!/usr/bin/env python3
"""Independent missing-claim scheduling proof, never a volume mount/health proof."""
import argparse
import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import json

_spec = importlib.util.spec_from_file_location("scheduling_oracle", Path(__file__).with_name("pod-scheduling-oracle.py"))
common = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(common)
require, read, decode, digest, canonical, ident = (
    common.require, common.read, common.decode, common.digest, common.canonical, common.ident)
NS, TARGET, CLAIM, VOLUME = "sre-pvc-lab", "pvc-target", "work-data", "sre-pvc-lab-static"


def missing_claim(message):
    # Scheduler may append preemption details; reject other filter failures.
    return type(message) is str and bool(re.fullmatch(
        r'0/1 nodes are available: (?:1 )?persistentvolumeclaim "work-data" not found(?:\.(?: not found| [Pp]reemption: .*)?)?', message))


def pod_facts(raw, phase, capacity):
    obj = decode(raw)
    meta, spec, status = obj["metadata"], obj["spec"], obj["status"]
    name = "pvc-before" if phase == "before" else TARGET
    require(obj["apiVersion"] == "v1" and obj["kind"] == "Pod" and
            (meta["namespace"], meta["name"]) == (NS, name) and not meta.get("deletionTimestamp"),
            "Pod identity mismatch")
    uid, rv = ident(meta["uid"]), ident(meta["resourceVersion"])
    require(spec["schedulerName"] == "default-scheduler" and len(spec["containers"]) == 1 and
            all(not spec.get(key) for key in ("initContainers", "ephemeralContainers", "nodeSelector",
                "affinity", "schedulingGates", "overhead", "resourceClaims", "resources")),
            "unexpected scheduling constraints")
    app = spec["containers"][0]
    require(app["name"] == "app" and app["image"] == "busybox:1.36.1" and
            app["command"] == ["sh", "-c", "sleep 600"] and app["resources"]["requests"]["cpu"] == "10m",
            "unexpected controlled workload")
    require(common.cpu(app["resources"]["requests"]["cpu"]) <= capacity["allocatable_mcpu"],
            "CPU request exceeds node capacity")
    if phase == "before":
        require(not spec.get("volumes") and not app.get("volumeMounts"), "control must not use claim")
    else:
        require(spec["volumes"] == [{"name": "data", "persistentVolumeClaim": {"claimName": CLAIM}}]
                and app["volumeMounts"] == [{"name": "data", "mountPath": "/data"}],
                "target must reference exactly the missing claim")
    if phase == "during":
        conditions = [c for c in status.get("conditions", []) if c["type"] == "PodScheduled"]
        require(not spec.get("nodeName") and status["phase"] == "Pending" and
                not status.get("containerStatuses") and len(conditions) == 1 and
                conditions[0]["status"] == "False" and conditions[0]["reason"] == "Unschedulable" and
                missing_claim(conditions[0]["message"]), "missing independent claim scheduler condition")
    else:
        require(spec.get("nodeName") == capacity["name"] and status["phase"] in ("Pending", "Running"),
                "Pod is not scheduler-bound")
    normalized = decode(canonical(spec).encode())
    normalized.pop("nodeName", None)
    normalized.pop("volumes", None)
    normalized["containers"][0].pop("volumeMounts", None)
    return {"uid": uid, "resource_version": rv, "bound_node": spec.get("nodeName", ""),
            "pod_phase": status["phase"], "control_spec_sha256": digest(canonical(normalized).encode()),
            "claim_name": "" if phase == "before" else CLAIM}


def claim_facts(raw, volume_raw, phase):
    data = decode(raw)
    require(data["apiVersion"] == "v1" and data["kind"] == "PersistentVolumeClaimList" and
            data["metadata"].get("continue", "") == "", "invalid claim list")
    if phase != "after":
        require(data["items"] == [], "claim not absent")
        return {"claim_present": False}
    require(len(data["items"]) == 1, "expected one claim")
    claim = data["items"][0]
    meta, spec = claim["metadata"], claim["spec"]
    uid = ident(meta["uid"])
    require(claim.get("apiVersion", "v1") == "v1" and claim.get("kind", "PersistentVolumeClaim") == "PersistentVolumeClaim" and
            (meta["namespace"], meta["name"]) == (NS, CLAIM) and not meta.get("deletionTimestamp") and
            claim["status"]["phase"] == "Bound" and spec["volumeName"] == VOLUME and
            meta.get("annotations", {}).get("pv.kubernetes.io/bind-completed") == "yes" and
            spec["storageClassName"] == "" and spec["accessModes"] == ["ReadWriteOnce"] and
            spec["resources"]["requests"]["storage"] == "1Mi", "claim not bound to controlled volume")
    pv = decode(volume_raw)
    vmeta, vspec = pv["metadata"], pv["spec"]
    ref = vspec["claimRef"]
    require(pv["apiVersion"] == "v1" and pv["kind"] == "PersistentVolume" and vmeta["name"] == VOLUME and
            not vmeta.get("deletionTimestamp") and pv["status"]["phase"] == "Bound" and
            vmeta.get("annotations", {}).get("pv.kubernetes.io/bound-by-controller") == "yes" and
            (ref["namespace"], ref["name"], ref["uid"]) == (NS, CLAIM, uid) and
            vspec["capacity"]["storage"] == "1Mi" and vspec["accessModes"] == ["ReadWriteOnce"] and
            vspec.get("storageClassName", "") == "" and vspec["hostPath"]["path"] == "/tmp/sre-pvc-lab-static",
            "volume not bound to exact claim UID")
    return {"claim_present": True, "claim_uid": uid, "volume_uid": ident(vmeta["uid"]), "volume_name": VOLUME}


def capture_phase(root, phase, capacity):
    path = root / phase
    names = {"pod.json", "events.json", "claims.json"}
    if phase == "during":
        names |= {"observer.json", "report.json"}
    if phase == "after":
        names.add("volume.json")
    require(path.is_dir() and not path.is_symlink() and {p.name for p in path.iterdir()} == names,
            "unexpected phase inventory")
    raw = {name: read(path / name) for name in names}
    facts = pod_facts(raw["pod.json"], phase, capacity)
    facts.update(claim_facts(raw["claims.json"], raw.get("volume.json"), phase))
    name = "pvc-before" if phase == "before" else TARGET
    facts["event_uids"] = common.event(raw["events.json"], name, facts["uid"], phase,
                                       capacity["name"], namespace=NS, failure=missing_claim)
    if phase == "during":
        common.validate_observer(raw, facts, NS, TARGET)
    facts["sha256"] = {name: digest(data) for name, data in sorted(raw.items())}
    return facts, raw


def pair(observations):
    before, during, after = (observations[p] for p in common.PHASES)
    require(before["uid"] != during["uid"] == after["uid"] and
            len({v["control_spec_sha256"] for v in observations.values()}) == 1 and
            during["resource_version"] != after["resource_version"], "same-Pod recovery identity/spec mismatch")


def review(root, sha, mode, native):
    # common.review independently invokes verify-pod-report on captured bytes.
    return common.review(root, sha, mode, native, capture=capture_phase, pair=pair,
                         namespace=NS, target=TARGET, verdict="MATCHED_CONTROLLED_MISSING_PVC_SCHEDULING_RECOVERY")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("verify", "phase"))
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--phase", choices=common.PHASES)
    parser.add_argument("--expected-sha")
    parser.add_argument("--mode", choices=("kind-node", "control-plane-fixture"))
    parser.add_argument("--native", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "phase":
            require(args.phase is not None, "phase required")
            result, _ = capture_phase(args.directory, args.phase,
                                      common.node(read(args.directory / "nodes-before.json")))
        else:
            require(args.expected_sha and args.mode and args.native, "exact SHA/mode/native required")
            result = review(args.directory, args.expected_sha, args.mode, args.native.resolve(strict=True))
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError, RecursionError, subprocess.SubprocessError) as exc:
        print("UNKNOWN: PVC scheduling evidence rejected: " + str(exc), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
