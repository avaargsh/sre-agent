#!/usr/bin/env python3
"""Replay a pinned, transferred EndpointSlice controller fixture proof offline.

Only trusted reviewer CLIs are executed. The proof itself is data, copied from
bounded no-follow reads to a private staging directory. This is structural
replay of reported lab observations, not source or hardware attestation.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from incident_manifest import read_file

PHASES = ("before", "during", "after")
FILES = {"admin-pods.json", "admin-service.json", "admin-slices.json", "capture.json",
         "capture.sha256", "ccp-baseline-rca.json", "ccp-synthetic-gpu.json",
         "ccp-synthetic-rca.json", "replay.json"}
ROOT_FILES = {"admin-node.json", "rbac.json"}
MAX_PROOF_BYTES = 32 << 20
INVENTORY = ROOT_FILES | {f"{phase}/{name}" for phase in PHASES for name in FILES}
GIT_SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
NS = "golden-demo"
SERVICE = "checkout-api"
NODE = "endpoint-fixture-worker"
PODS = ("checkout-fixture-0", "checkout-fixture-1")
CCP_SHA = "6aa4785b8686edde79a3b9a1e5320205703b57fe"
RBAC = {"service_get": 200, "slice_list": 200, "service_patch": 403,
        "slice_create": 403, "pod_list": 403, "secrets": 403}
BINARIES = {"SRE_KUBE_APISERVER_BIN", "SRE_ETCD_BIN", "SRE_KUBECTL_BIN",
            "SRE_KUBE_CONTROLLER_MANAGER_BIN", "SRE_ENDPOINT_ORACLE_NATIVE"}
FALSE_FLAGS = ("source_authenticated", "live_kind_verified",
               "workload_recovery_verified", "execution_authorized")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("nonfinite JSON constant")


def parse(raw):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)
    require(type(obj) is dict, "JSON object required")
    return obj


def identity(value):
    require(type(value) is str and re.fullmatch(r"[!-~]{1,253}", value), "invalid identity")
    return value


def stamp(value):
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", value)
    require(match is not None, "expected UTC timestamp")
    return datetime.fromisoformat(match[1]), (match[2] or "").ljust(9, "0")


def read_inventory(proof, pin, expected_sha, expected_tree):
    for value, pattern in ((pin, DIGEST), (expected_sha, GIT_SHA), (expected_tree, GIT_SHA)):
        require(type(value) is str and pattern.fullmatch(value), "invalid independent pin")
    # Only fixed directory/member names are opened, never manifest paths.
    root = os.open(proof, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(set(os.listdir(root)) == ROOT_FILES | set(PHASES) | {"manifest.json"}, "proof inventory")
        manifest_raw = read_file(root, "manifest.json", 65536)
        require(sha(manifest_raw) == pin, "manifest pin mismatch")
        manifest = parse(manifest_raw)
        require(set(manifest) == {"schema_version", "git_sha", "git_tree", "service_uid",
                    "pod_uids", "ready_endpoint_counts", "real_endpointslice_controller",
                    "synthetic_pod_status", "binaries", "files", *FALSE_FLAGS}
                and manifest["schema_version"] == "sre.endpointslice-controller-fixture/v1"
                and manifest["git_sha"] == expected_sha and manifest["git_tree"] == expected_tree
                and manifest["real_endpointslice_controller"] is True
                and manifest["synthetic_pod_status"] is True
                and all(manifest[k] is False for k in FALSE_FLAGS)
                and manifest["ready_endpoint_counts"] == [2, 0, 2]
                and all(type(n) is int for n in manifest["ready_endpoint_counts"]),
                "manifest contract")
        require(set(manifest["binaries"]) == BINARIES
                and all(DIGEST.fullmatch(v) for v in manifest["binaries"].values()), "binary digests")
        require(set(manifest["files"]) == INVENTORY, "manifest member inventory")
        require(set(manifest["pod_uids"]) == set(PODS)
                and len({identity(v) for v in manifest["pod_uids"].values()}) == len(PODS),
                "Pod identities")
        identity(manifest["service_uid"])
        files = {}
        def collect(directory, name, relative):
            files[relative] = read_file(directory, name)
            require(sum(map(len, files.values())) <= MAX_PROOF_BYTES, "proof exceeds size limit")
        for name in ROOT_FILES:
            collect(root, name, name)
        for phase in PHASES:
            directory = os.open(phase, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
            try:
                require(set(os.listdir(directory)) == FILES, "phase inventory")
                for name in FILES:
                    collect(directory, name, f"{phase}/{name}")
                require(set(os.listdir(directory)) == FILES, "phase inventory changed")
            finally:
                os.close(directory)
        require(set(os.listdir(root)) == ROOT_FILES | set(PHASES) | {"manifest.json"}, "proof inventory changed")
        require(manifest["files"] == {name: sha(raw) for name, raw in files.items()}, "member digest mismatch")
    finally:
        os.close(root)
    return manifest, files


def pod_rows(raw, manifest, ready):
    data = parse(raw)
    require(data["kind"] == "PodList" and data["apiVersion"] == "v1"
            and not data["metadata"].get("continue"), "Pod list shape")
    by_name = {}
    for pod in data["items"]:
        meta, spec, status = pod["metadata"], pod["spec"], pod["status"]
        name = meta["name"]
        require(name in PODS and name not in by_name
                and meta["uid"] == manifest["pod_uids"][name] and meta["namespace"] == NS
                and meta["labels"]["app"] == SERVICE and not meta.get("deletionTimestamp")
                and spec["nodeName"] == NODE and status["phase"] == "Running"
                and [c["status"] for c in status["conditions"] if c["type"] == "Ready"]
                == ["True" if ready else "False"]
                and status["podIP"] == f"10.244.0.{10 + PODS.index(name)}"
                and status["podIPs"] == [{"ip": status["podIP"]}], "Pod fixture identity/status")
        identity(meta["resourceVersion"])
        by_name[name] = pod
    require(set(by_name) == set(PODS), "incomplete Pod fixture set")
    return by_name


def slice_rows(raw, manifest, pods, ready):
    data = parse(raw)
    require(data["kind"] == "EndpointSliceList" and data["apiVersion"] == "discovery.k8s.io/v1"
            and not data["metadata"].get("continue"), "EndpointSlice list shape")
    seen = set()
    for item in data["items"]:
        meta = item["metadata"]
        require(meta["namespace"] == NS and meta["labels"]["kubernetes.io/service-name"] == SERVICE
                and meta["labels"]["endpointslice.kubernetes.io/managed-by"] == "endpointslice-controller.k8s.io"
                and item["addressType"] == "IPv4"
                and item["ports"] == [{"name": "http", "protocol": "TCP", "port": 8080}],
                "controller-managed slice shape")
        owners = meta["ownerReferences"]
        require(len(owners) == 1 and owners[0]["controller"] is True
                and all(owners[0].get(k) == v for k, v in {"apiVersion": "v1", "kind": "Service",
                    "name": SERVICE, "uid": manifest["service_uid"]}.items()), "Service controller owner")
        for ep in item["endpoints"]:
            ref = ep["targetRef"]
            name = ref["name"]
            require(name in pods and name not in seen and ref["kind"] == "Pod"
                    and ref.get("apiVersion", "v1") == "v1" and ref["namespace"] == NS
                    and ref["uid"] == pods[name]["metadata"]["uid"] and ep["nodeName"] == NODE
                    and ep["addresses"] == [pods[name]["status"]["podIP"]]
                    and ep["conditions"]["ready"] is ready, "EndpointSlice Pod target mismatch")
            seen.add(name)
    require(seen == set(PODS), "incomplete EndpointSlice target set")


def synthetic_gpu(raw, report, node, pod):
    gpu = parse(raw)
    require(gpu["build"] == f"compute-control-panel controller-identity-fixture (commit {CCP_SHA}, built synthetic)"
            and gpu["schema"] == "ccp.scoped-node-gpu-observation.v1"
            and all(gpu[k] is False for k in ("local_host_attested", "signed", "capacity_authority")),
            "expected synthetic CCP fixture")
    obs = gpu["observation"]
    refs = obs["references"]
    meta = pod["metadata"]
    require(obs["node_name"] == NODE and refs["Namespace"] == NS
            and refs["NodeUID"] == node["uid"] and refs["NodeResourceVersion"] == node["resourceVersion"]
            and refs["Pods"] == [{"Namespace": NS, "Name": PODS[0], "UID": meta["uid"],
                                  "ResourceVersion": meta["resourceVersion"], "NodeName": NODE,
                                  "Deleting": False}]
            and refs["Pods"][0]["Deleting"] is False, "CCP fixture identity mismatch")
    snap = refs["Snapshot"]
    require(snap["PluginAssignments"] == [{"Namespace": NS, "Pod": PODS[0], "Container": "checkout",
                    "ResourceName": "nvidia.com/gpu", "DeviceID": "opaque-device"}]
            and snap["ClaimReferences"] == [{"Namespace": NS, "Pod": PODS[0], "Container": "checkout",
                    "ClaimNamespace": NS, "ClaimName": "synthetic-claim"}], "CCP fixture reference mismatch")
    read = report["read_timeline"][1]
    require(snap["StartedAt"] == read["started_at"] and snap["FinishedAt"] == read["completed_at"]
            and all(s["StartedAt"] == s["FinishedAt"] == report["collection_started_at"]
                    for s in obs["native"].values()), "CCP fixture window mismatch")


def validate_phase(group, manifest, node, ready):
    capture = parse(group["capture.json"])
    report = capture["report"]
    require(group["capture.sha256"] == (sha(group["capture.json"]) + "\n").encode(),
            "capture pin mismatch")
    require(report["target"] == {"namespace": NS, "name": SERVICE, "uid": manifest["service_uid"]}
            and report["expected_selector"] == {"app": SERVICE}
            and report["expected_target_port"] == 8080
            and type(report["ready_endpoints"]) is int and report["ready_endpoints"] == (2 if ready else 0)
            and report["classification"] == ("READY_ENDPOINTS_OBSERVED" if ready else "NO_READY_ENDPOINTS_OBSERVED")
            and report["source_authenticated"] is False, "Endpoint report contract")
    require(base64.b64decode(capture["service_before_raw"], validate=True) ==
            base64.b64decode(capture["service_after_raw"], validate=True) == group["admin-service.json"]
            and base64.b64decode(capture["endpoint_slices_raw"], validate=True) == group["admin-slices.json"],
            "admin and captured bytes disagree")
    svc = parse(group["admin-service.json"])
    require(svc["kind"] == "Service" and svc["apiVersion"] == "v1"
            and svc["metadata"]["name"] == SERVICE and svc["metadata"]["namespace"] == NS
            and svc["metadata"]["uid"] == manifest["service_uid"], "Service fixture identity")
    pods = pod_rows(group["admin-pods.json"], manifest, ready)
    slice_rows(group["admin-slices.json"], manifest, pods, ready)
    synthetic_gpu(group["ccp-synthetic-gpu.json"], report, node, pods[PODS[0]])
    return report


def run(argv, cwd):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env.update(PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")
    result = subprocess.run(argv, cwd=cwd, env=env, timeout=25, capture_output=True, check=True)
    require(not result.stderr and 0 < len(result.stdout) <= 16 << 20, "review CLI output")
    return result.stdout


def verify(proof, pin, expected_sha, expected_tree, native, rca):
    manifest, files = read_inventory(proof, pin, expected_sha, expected_tree)
    proof = proof.resolve(strict=True)
    native, rca = native.resolve(strict=True), rca.resolve(strict=True)
    require(all(p.is_file() and os.access(p, os.X_OK) and not p.is_relative_to(proof)
                for p in (native, rca)), "trusted review CLIs must be outside the proof")
    node = parse(files["admin-node.json"])
    require(node["apiVersion"] == "v1" and node["kind"] == "Node" and node["metadata"]["name"] == NODE,
            "Node fixture identity")
    node = node["metadata"]
    identity(node["uid"])
    identity(node["resourceVersion"])
    require(parse(files["rbac.json"]) == RBAC, "RBAC fixture result")
    require(len({files[f"{p}/admin-service.json"] for p in PHASES}) == 1, "Service changed across phases")
    previous = None
    receipts = {}
    with tempfile.TemporaryDirectory(prefix="sre-controller-review-") as tmp:
        work = Path(tmp)
        for phase, ready in zip(PHASES, (True, False, True), strict=True):
            group = {name: files[f"{phase}/{name}"] for name in FILES}
            report = validate_phase(group, manifest, node, ready)
            begin, end = stamp(report["collection_started_at"]), stamp(report["observed_at"])
            require(begin <= end and (previous is None or previous < begin), "phase chronology")
            previous = end
            stage = work / phase
            stage.mkdir(mode=0o700)
            for name, raw in group.items():
                (stage / name).write_bytes(raw)
            cap, gpu = stage / "capture.json", stage / "ccp-synthetic-gpu.json"
            cap_pin, gpu_pin = sha(group["capture.json"]), sha(group["ccp-synthetic-gpu.json"])
            replay = run([str(native), "replay-service-endpoints", "--namespace", NS,
                          "--service", SERVICE, "--uid", manifest["service_uid"], "--expected-target-port", "8080",
                          "--expected-selector", f"app={SERVICE}", "--capture", str(cap), "--sha256", cap_pin], work)
            require(replay == group["replay.json"], "native replay disagrees")
            receipt = parse(replay)
            require(receipt["status"] == "REPLAYED" and receipt["archive_sha256"] == cap_pin
                    and receipt["ready_endpoints"] == report["ready_endpoints"]
                    and receipt["classification"] == report["classification"]
                    and all(receipt[k] is False for k in ("source_authenticated", "causality_verified",
                                                         "execution_authorized")), "native receipt contract")
            base = [str(rca), "render-endpoint-capture", str(cap), "--format", "rca-json"]
            baseline = run(base, work)
            joint = run(base + ["--ccp-gpu-capture", str(gpu), "--endpoint-sha256", cap_pin,
                        "--gpu-sha256", gpu_pin, "--gpu-producer-sha", CCP_SHA, "--gpu-node", NODE,
                        "--gpu-node-uid", node["uid"], "--gpu-namespace", NS,
                        "--gpu-as-of", report["observed_at"]], work)
            require(baseline == group["ccp-baseline-rca.json"] and joint == group["ccp-synthetic-rca.json"],
                    "Python RCA replay disagrees")
            parsed = parse(joint)
            context = parsed.pop("ccp_gpu_context")
            chain = context["reported_reference_chain"]
            require(parsed == parse(baseline)
                    and context["endpoint_capture_sha256"] == cap_pin
                    and context["gpu_observation"]["archive_sha256"] == gpu_pin
                    and chain["reported_reference_windows_overlap"] is True
                    and chain["status"] == "REPORTED_POD_REFERENCE_MATCH"
                    and all(type(chain[k]) is int and chain[k] == 1 for k in
                            ("matched_pod_count", "matched_plugin_reference_count", "matched_claim_reference_count"))
                    and all(chain[k] is False for k in ("physical_gpu_mapping_verified",
                         "node_uid_independently_verified", "complete_occupancy_known"))
                    and all(context[k] is False for k in ("same_cluster_verified", "service_to_node_verified",
                         "service_to_gpu_verified", "source_authenticated", "independently_verified",
                         "root_cause_verified", "business_impact_verified", "recovery_verified",
                         "collection_authorized", "capacity_authority", "execution_authorized")),
                    "joint RCA contract")
            receipts[phase] = {"ready_endpoints": report["ready_endpoints"], "capture_sha256": cap_pin,
                               "gpu_fixture_sha256": gpu_pin, "native_replay_sha256": sha(replay),
                               "joint_rca_sha256": sha(joint)}
    with native.open("rb") as stream:
        reviewer_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"schema_version": "sre.endpointslice-controller-review/v1", "status": "STRUCTURALLY_LINKED",
            "git_sha": expected_sha, "git_tree": expected_tree, "manifest_sha256": pin,
            "reported_producer_native_sha256": manifest["binaries"]["SRE_ENDPOINT_ORACLE_NATIVE"],
            "reviewer_native_sha256": reviewer_digest, "ready_endpoint_counts": [2, 0, 2],
            "files_checked": len(files), "phases": receipts, "synthetic_gpu_fixture": True,
            "reported_controller_fixture_replayed": True, "source_authenticated": False,
            "live_kind_verified": False, "physical_gpu_mapping_verified": False,
            "workload_recovery_verified": False, "root_cause_verified": False,
            "hosted_ci_verified": False, "production_eligible": False, "execution_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("proof", "native-cli", "rca-cli"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("manifest-sha256", "expected-sha", "expected-tree"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        result = verify(args.proof, args.manifest_sha256, args.expected_sha, args.expected_tree,
                        args.native_cli, args.rca_cli)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError,
            RecursionError, subprocess.SubprocessError):
        print("UNKNOWN: EndpointSlice controller proof rejected", file=sys.stderr)
        return 3
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
