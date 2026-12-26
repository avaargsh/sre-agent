#!/usr/bin/env python3
"""Offline independent recheck of a pinned CCP/controller fixture v2 transfer.

Strict mode is the default. The receipt describes reported fixture evidence;
it neither runs CCP nor authenticates the producer or a physical GPU.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlencode

from incident_manifest import read_file
from verify_controller_proof import (
    DIGEST, GIT_SHA, NODE, NS, PHASES, PODS, SERVICE, identity, parse,
    pod_rows, require, run, sha, slice_rows, stamp, unique, reject_constant,
)

FILES = {"admin-pods.json", "admin-service.json", "admin-slices.json", "api-reads.json",
         "as-of.txt", "baseline-rca.json", "capture.json", "ccp.json", "joint-rca.json",
         "producer.log", "rejected-pins.json", "replay.json"}
ROOT_FILES = {"node-before.json", "node-after-conflict.json", "ccp-rbac.json", "conflict-api-reads.json",
              "conflict-action.json", "conflict.log"}
INVENTORY = ROOT_FILES | {f"{phase}/{name}" for phase in PHASES for name in FILES}
MAX_PROOF_BYTES = 32 << 20
MODES = ("unix-grpc", "in-process-fixture")
LAB_BINARIES = {"SRE_KUBE_APISERVER_BIN", "SRE_ETCD_BIN", "SRE_KUBECTL_BIN", "SRE_KUBE_CONTROLLER_MANAGER_BIN"}
BINARY_DIGESTS = {"harness_sha256", "ccp_test_binary_sha256", "native_sre_sha256", "installed_rca_launcher_sha256"}
TRUE_FLAGS = ("real_kubernetes_api", "real_endpointslice_controller", "production_ccp_tls_reader",
              "synthetic_pod_status", "synthetic_nvml_smi", "node_revision_conflict_rejected")
FALSE_FLAGS = ("source_authenticated", "physical_gpu_mapping_verified", "live_kind_verified",
               "workload_recovery_verified", "execution_authorized")
MODE_FLAGS = ("production_ccp_grpc_client", "synthetic_grpc_server", "synthetic_in_process_reader")
RBAC = {"node_get": 200, "pods_list": 200, "nodes_list": 403, "other_node": 403, "foreign_pods": 403,
        "node_patch": 403, "secrets": 403, "endpoint_slices": 403}
API_SEQUENCE = (("get", f"/api/v1/nodes/{NODE}", 200),
                ("list", f"/api/v1/namespaces/{NS}/pods?" + urlencode(
                    {"fieldSelector": f"spec.nodeName={NODE}", "limit": 100}), 200)) * 2
NEGATIVE = {"--gpu-sha256": "0"*64, "--gpu-producer-sha": "0"*40,
            "--endpoint-sha256": "0"*64, "--gpu-node-uid": "wrong-node-uid"}
AUTHORITY = ("same_cluster_verified", "service_to_node_verified", "service_to_gpu_verified",
             "source_authenticated", "independently_verified", "root_cause_verified",
             "business_impact_verified", "recovery_verified", "collection_authorized",
             "capacity_authority", "execution_authorized")


def read_inventory(proof, pin, sre_sha, sre_tree, ccp_sha, ccp_tree, expected_mode):
    require(expected_mode in MODES, "invalid mode")
    for value, pattern in ((pin, DIGEST), *((v, GIT_SHA) for v in (sre_sha, sre_tree, ccp_sha, ccp_tree))):
        require(type(value) is str and pattern.fullmatch(value), "invalid independent pin")
    root = os.open(proof, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        expected = ROOT_FILES | set(PHASES) | {"manifest.json"}
        require(set(os.listdir(root)) == expected, "proof inventory")
        raw = read_file(root, "manifest.json", 65536)
        require(sha(raw) == pin, "manifest pin mismatch")
        m = parse(raw)
        require(set(m) == {"schema_version", "sre_sha", "sre_tree", "ccp_sha", "ccp_tree", "go_version",
                    "lab_binary_sha256", "ready_endpoint_counts", "podresources_mode", "files",
                    *BINARY_DIGESTS, *TRUE_FLAGS, *FALSE_FLAGS, *MODE_FLAGS}
                and m["schema_version"] == "sre.ccp-controller-transfer-fixture/v2"
                and (m["sre_sha"], m["sre_tree"], m["ccp_sha"], m["ccp_tree"]) == (sre_sha, sre_tree, ccp_sha, ccp_tree)
                and m["ready_endpoint_counts"] == [2, 0, 2]
                and all(type(n) is int for n in m["ready_endpoint_counts"])
                and all(m[k] is True for k in TRUE_FLAGS)
                and all(m[k] is False for k in FALSE_FLAGS), "manifest contract")
        strict = expected_mode == "unix-grpc"
        require(m["podresources_mode"] == expected_mode
                and m["production_ccp_grpc_client"] is strict
                and m["synthetic_grpc_server"] is strict
                and m["synthetic_in_process_reader"] is (not strict), "mode contract")
        require(type(m["go_version"]) is str and re.fullmatch(r"go version go[!-~]+ linux/[!-~]+", m["go_version"])
                and set(m["lab_binary_sha256"]) == LAB_BINARIES
                and all(DIGEST.fullmatch(v) for v in m["lab_binary_sha256"].values())
                and all(DIGEST.fullmatch(m[k]) for k in BINARY_DIGESTS), "binary metadata")
        require(set(m["files"]) == INVENTORY, "manifest member inventory")
        files = {}
        size = 0
        def collect(directory, names, prefix=""):
            nonlocal size
            for name in names:
                data = read_file(directory, name)
                size += len(data)
                require(size <= MAX_PROOF_BYTES, "proof exceeds size limit")
                files[prefix + name] = data
        collect(root, ROOT_FILES)
        for phase in PHASES:
            fd = os.open(phase, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
            try:
                require(set(os.listdir(fd)) == FILES, "phase inventory")
                collect(fd, FILES, phase + "/")
                require(set(os.listdir(fd)) == FILES, "phase inventory changed")
            finally:
                os.close(fd)
        require(set(os.listdir(root)) == expected, "proof inventory changed")
        require(m["files"] == {k: sha(v) for k, v in files.items()}, "member digest mismatch")
    finally:
        os.close(root)
    return m, files


def audit(raw):
    rows = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)
    require(type(rows) is list and len(rows) == 4, "API audit count")
    previous = None
    for row, expected in zip(rows, API_SEQUENCE, strict=True):
        require(set(row) == {"verb", "uri", "code", "received_at", "completed_at"}
                and (row["verb"], row["uri"], row["code"]) == expected
                and type(row["code"]) is int, "API audit scope/order")
        begin, end = stamp(row["received_at"]), stamp(row["completed_at"])
        require(begin <= end and (previous is None or previous <= begin), "API audit chronology")
        previous = end
    return rows


def node_meta(raw):
    obj = parse(raw)
    require(obj["kind"] == "Node" and obj["apiVersion"] == "v1" and obj["metadata"]["name"] == NODE, "Node identity")
    meta = obj["metadata"]
    identity(meta["uid"])
    identity(meta["resourceVersion"])
    return meta


def verify_log(raw, expected):
    lines = raw.decode("utf-8").splitlines()
    require(len(lines) == 4 and lines[0] == "=== RUN   TestSREControllerTransfer"
            and re.fullmatch(r"\s+[A-Za-z0-9_]+[.]go:[0-9]+: " + re.escape(expected), lines[1])
            and re.fullmatch(r"--- PASS: TestSREControllerTransfer \([0-9.]+s\)", lines[2])
            and lines[3] == "PASS", "producer log")


def gpu_window(raw, ccp_sha, node, pod, mode, log, rows, report, as_of):
    data = parse(raw)
    require(data["build"] == f"compute-control-panel controller-api-fixture (commit {ccp_sha}, built synthetic)"
            and data["schema"] == "ccp.scoped-node-gpu-observation.v1"
            and data["api_node_pinned"] is True and data["namespace_scoped"] is True
            and all(data[k] is False for k in ("local_host_attested", "signed", "capacity_authority")),
            "CCP archive contract")
    verify_log(log, f"production CCP TLS API reader and scoped collector completed; PodResources mode={mode}; synthetic CPU sources only")
    obs, meta = data["observation"], pod["metadata"]
    refs = obs["references"]
    require(obs["node_name"] == NODE and refs["Namespace"] == NS
            and refs["NodeUID"] == node["uid"] and refs["NodeResourceVersion"] == node["resourceVersion"]
            and refs["Pods"] == [{"Namespace": NS, "Name": PODS[0], "UID": meta["uid"],
                                "ResourceVersion": meta["resourceVersion"], "NodeName": NODE, "Deleting": False}]
            and refs["Pods"][0]["Deleting"] is False, "CCP Pod/Node revision mismatch")
    snap = refs["Snapshot"]
    require(snap["PluginAssignments"] == [{"Namespace": NS, "Pod": PODS[0], "Container": "checkout",
                    "ResourceName": "nvidia.com/gpu", "DeviceID": "synthetic-opaque-device"}]
            and snap["ClaimReferences"] == [{"Namespace": NS, "Pod": PODS[0], "Container": "checkout",
                    "ClaimNamespace": NS, "ClaimName": "synthetic-claim"}], "CCP references")
    n, s = obs["native"]["nvml"], obs["native"]["nvidia_smi"]
    t = report["read_timeline"][1]
    require(t["name"] == "endpoint_slice_list", "EndpointSlice read name")
    # Compare actual retained UTC stamps to nanosecond resolution; no rounding.
    timeline = [rows[1]["completed_at"], n["StartedAt"], n["FinishedAt"], s["StartedAt"], s["FinishedAt"],
                snap["StartedAt"], report["collection_started_at"], t["started_at"], t["completed_at"],
                report["observed_at"], snap["FinishedAt"], rows[2]["received_at"], rows[3]["completed_at"], as_of]
    times = [stamp(v) for v in timeline]
    require(times == sorted(times) and times[5] < times[10], "observation/audit window mismatch")


def reject_cli(argv, cwd):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env.update(PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")
    result = subprocess.run(argv, cwd=cwd, env=env, timeout=25, capture_output=True)
    require(result.returncode == 2 and not result.stdout, "incorrect pin was not rejected")


def verify(proof, pin, sre_sha, sre_tree, ccp_sha, ccp_tree, native, rca, expected_mode="unix-grpc"):
    m, files = read_inventory(proof, pin, sre_sha, sre_tree, ccp_sha, ccp_tree, expected_mode)
    proof = proof.resolve(strict=True)
    native, rca = native.resolve(strict=True), rca.resolve(strict=True)
    require(all(p.is_file() and os.access(p, os.X_OK) and not p.is_relative_to(proof)
                for p in (native, rca)), "trusted review CLIs must be outside the proof")
    node, changed = node_meta(files["node-before.json"]), node_meta(files["node-after-conflict.json"])
    require(node["uid"] == changed["uid"] and node["resourceVersion"] != changed["resourceVersion"]
            and changed["labels"]["revision-fixture"] == "changed"
            and node.get("labels", {}).get("revision-fixture") != "changed", "Node conflict identity")
    verify_log(files["conflict.log"], f"GPU_IDENTITY_CONFLICT: no partial observation; PodResources mode={expected_mode}")
    action = parse(files["conflict-action.json"])
    conflict_rows = audit(files["conflict-api-reads.json"])
    require(set(action) == {"started_at", "completed_at"}
            and stamp(conflict_rows[1]["completed_at"]) <= stamp(action["started_at"])
            <= stamp(action["completed_at"]) <= stamp(conflict_rows[2]["received_at"]), "conflict patch window")
    require(parse(files["ccp-rbac.json"]) == RBAC, "RBAC result")
    require(len({files[f"{p}/admin-service.json"] for p in PHASES}) == 1, "Service changed across phases")
    svc = parse(files["before/admin-service.json"])
    require(svc["kind"] == "Service" and svc["apiVersion"] == "v1"
            and svc["metadata"]["name"] == SERVICE and svc["metadata"]["namespace"] == NS, "Service identity")
    service_uid = identity(svc["metadata"]["uid"])
    pod_uids = None
    previous = None
    receipts = {}
    with tempfile.TemporaryDirectory(prefix="sre-ccp-controller-review-") as tmp:
        work = Path(tmp)
        for phase, ready in zip(PHASES, (True, False, True), strict=True):
            group = {name: files[f"{phase}/{name}"] for name in FILES}
            cap = parse(group["capture.json"])
            report = cap["report"]
            require(report["target"] == {"namespace": NS, "name": SERVICE, "uid": service_uid}
                    and report["expected_selector"] == {"app": SERVICE} and report["expected_target_port"] == 8080
                    and type(report["ready_endpoints"]) is int and report["ready_endpoints"] == (2 if ready else 0)
                    and report["classification"] == ("READY_ENDPOINTS_OBSERVED" if ready else "NO_READY_ENDPOINTS_OBSERVED")
                    and report["source_authenticated"] is False, "Endpoint report contract")
            require(base64.b64decode(cap["service_before_raw"], validate=True) ==
                    base64.b64decode(cap["service_after_raw"], validate=True) == group["admin-service.json"]
                    and base64.b64decode(cap["endpoint_slices_raw"], validate=True) == group["admin-slices.json"],
                    "admin and captured bytes disagree")
            current = {p["metadata"]["name"]: identity(p["metadata"]["uid"]) for p in parse(group["admin-pods.json"])["items"]}
            require(set(current) == set(PODS) and len(set(current.values())) == len(PODS)
                    and (pod_uids is None or current == pod_uids), "Pod identity across phases")
            pod_uids = current
            scope = {"service_uid": service_uid, "pod_uids": pod_uids}
            pods = pod_rows(group["admin-pods.json"], scope, ready)
            slice_rows(group["admin-slices.json"], scope, pods, ready)
            rows = audit(group["api-reads.json"])
            as_of = group["as-of.txt"].decode("ascii").strip()
            require(previous is None or previous < stamp(rows[0]["received_at"]), "phase chronology")
            previous = stamp(as_of)
            gpu_window(group["ccp.json"], ccp_sha, node, pods[PODS[0]], expected_mode, group["producer.log"], rows, report, as_of)
            require(parse(group["rejected-pins.json"]) == {k: 2 for k in NEGATIVE}, "producer negative receipt")
            stage = work / phase
            stage.mkdir(mode=0o700)
            for name in ("capture.json", "ccp.json"):
                (stage / name).write_bytes(group[name])
            capture, gpu = stage / "capture.json", stage / "ccp.json"
            cap_pin, gpu_pin = sha(group["capture.json"]), sha(group["ccp.json"])
            replay = run([str(native), "replay-service-endpoints", "--namespace", NS, "--service", SERVICE, "--uid", service_uid,
                          "--expected-target-port", "8080", "--expected-selector", f"app={SERVICE}",
                          "--capture", str(capture), "--sha256", cap_pin], work)
            require(replay == group["replay.json"], "native replay disagreement")
            r = parse(replay)
            require(r["status"] == "REPLAYED" and r["archive_sha256"] == cap_pin
                    and r["ready_endpoints"] == report["ready_endpoints"] and r["classification"] == report["classification"]
                    and all(r[k] is False for k in ("source_authenticated", "causality_verified", "execution_authorized")), "native receipt")
            base = [str(rca), "render-endpoint-capture", str(capture), "--format", "rca-json"]
            args = ["--ccp-gpu-capture", str(gpu), "--endpoint-sha256", cap_pin, "--gpu-sha256", gpu_pin,
                    "--gpu-producer-sha", ccp_sha, "--gpu-node", NODE, "--gpu-node-uid", node["uid"],
                    "--gpu-namespace", NS, "--gpu-as-of", as_of]
            baseline, joint = run(base, work), run(base + args, work)
            require(baseline == group["baseline-rca.json"] and joint == group["joint-rca.json"], "RCA replay disagreement")
            parsed = parse(joint)
            ctx = parsed.pop("ccp_gpu_context")
            chain = ctx["reported_reference_chain"]
            require(parsed == parse(baseline) and ctx["endpoint_capture_sha256"] == cap_pin
                    and ctx["gpu_observation"]["archive_sha256"] == gpu_pin
                    and chain["status"] == "REPORTED_POD_REFERENCE_MATCH" and chain["reported_reference_windows_overlap"] is True
                    and all(type(chain[k]) is int and chain[k] == 1 for k in
                            ("matched_pod_count", "matched_plugin_reference_count", "matched_claim_reference_count"))
                    and all(chain[k] is False for k in ("physical_gpu_mapping_verified", "node_uid_independently_verified", "complete_occupancy_known"))
                    and all(ctx[k] is False for k in AUTHORITY), "joint RCA contract")
            for flag, value in NEGATIVE.items():
                wrong = args.copy()
                wrong[wrong.index(flag) + 1] = value
                reject_cli(base + wrong, work)
            receipts[phase] = {"ready_endpoints": r["ready_endpoints"], "capture_sha256": cap_pin, "gpu_sha256": gpu_pin,
                               "native_replay_sha256": sha(replay), "joint_rca_sha256": sha(joint)}
    require(previous < stamp(conflict_rows[0]["received_at"]), "conflict chronology")
    with native.open("rb") as stream:
        reviewer_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"schema_version": "sre.ccp-controller-transfer-review/v1", "status": "STRUCTURALLY_LINKED",
            "sre_sha": sre_sha, "sre_tree": sre_tree, "ccp_sha": ccp_sha, "ccp_tree": ccp_tree,
            "manifest_sha256": pin, "files_checked": len(files), "podresources_mode": expected_mode,
            "reported_production_ccp_grpc_client": m["production_ccp_grpc_client"],
            "reported_fixture_mode_satisfies_requested_mode": True, "reported_conflict_rejected": True,
            "reported_producer_native_sha256": m["native_sre_sha256"], "reviewer_native_sha256": reviewer_digest,
            "ready_endpoint_counts": [2, 0, 2], "phases": receipts, "identical_cli_outputs": 9, "rejected_pin_cases": 12,
            "genuine_kubelet_verified": False, "grpc_transport_independently_verified": False,
            "physical_gpu_mapping_verified": False, "source_authenticated": False, "hosted_ci_verified": False,
            "root_cause_verified": False, "workload_recovery_verified": False, "live_kind_verified": False,
            "production_eligible": False, "execution_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("proof", "native-cli", "rca-cli"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("manifest-sha256", "expected-sre-sha", "expected-sre-tree", "expected-ccp-sha", "expected-ccp-tree"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--expected-mode", choices=MODES, default="unix-grpc")
    args = parser.parse_args()
    try:
        result = verify(args.proof, args.manifest_sha256, args.expected_sre_sha, args.expected_sre_tree,
                        args.expected_ccp_sha, args.expected_ccp_tree, args.native_cli, args.rca_cli, args.expected_mode)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        print("UNKNOWN: CCP controller transfer proof rejected", file=sys.stderr)
        return 3
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
