#!/usr/bin/env python3
"""Exercise installed CCP GPU context CLI with explicitly synthetic archives.

No hardware, kubelet, credentials, network, or source-authentication claim.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from verify_installed_endpoint import canonical_json, read_json, require

SHA = "6aa4785b8686edde79a3b9a1e5320205703b57fe"
UUID = "GPU-00000000-0000-0000-0000-000000000001"
NOW = "2026-12-05T00:01:00Z"


def synthetic_gpu():
    def snap(a, b, device):
        return {"StartedAt": f"2026-12-05T00:00:0{a}Z",
                "FinishedAt": f"2026-12-05T00:00:0{b}Z", "Devices": [device]}
    return {
        "schema": "ccp.scoped-node-gpu-observation.v1",
        "build": f"compute-control-panel synthetic-wire (commit {SHA}, built synthetic)",
        "api_node_pinned": True, "namespace_scoped": True,
        "local_host_attested": False, "signed": False, "capacity_authority": False,
        "observation": {"node_name": "gpu-worker",
            "native": {"nvml": snap(1, 2, {"UUID": UUID, "TotalBytes": 64 << 30,
                "UsedBytes": 63 << 30, "TemperatureC": 42, "VolatileUncorrectedECC": 0,
                "GPUUtilizationPercent": 67, "MemoryActivityPercent": 23}),
                "nvidia_smi": snap(3, 4, {"UUID": UUID, "TotalMiB": 65536, "UsedMiB": 64512})},
            "references": {"Namespace": "demo", "NodeUID": "synthetic-node-uid",
                "NodeResourceVersion": "123",
                "Snapshot": {"StartedAt": "2026-12-05T00:00:05Z",
                    "FinishedAt": "2026-12-05T00:00:06Z",
                    "PluginAssignments": [{"Namespace": "demo", "Pod": "synthetic-infer",
                        "Container": "engine", "ResourceName": "nvidia.com/gpu",
                        "DeviceID": "synthetic-opaque-device"}],
                    "ClaimReferences": [{"Namespace": "demo", "Pod": "synthetic-infer",
                        "Container": "engine", "ClaimNamespace": "demo", "ClaimName": "synthetic-claim"}]},
                "Pods": [{"Namespace": "demo", "Name": "synthetic-infer",
                    "UID": "synthetic-infer-uid", "ResourceVersion": "125",
                    "NodeName": "gpu-worker", "Deleting": False}]}}
    }


def pin(raw):
    return hashlib.sha256(raw).hexdigest()


def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode()
    path.write_bytes(raw)
    return pin(raw)


def bind_slices(endpoint, slices):
    raw = json.dumps(slices, sort_keys=True).encode()
    endpoint["endpoint_slices_raw"] = base64.b64encode(raw).decode()
    endpoint["report"]["endpoint_slices_sha256"] = pin(raw)
    endpoint["report"]["read_timeline"][1]["response_sha256"] = pin(raw)


def synthetic_endpoint(fixture):
    require(fixture["synthetic"] is True and fixture["case"] == "readiness",
            "expected synthetic readiness fixture")
    capture = copy.deepcopy(fixture["capture"])
    report = capture["report"]
    report["collection_started_at"] = "2026-12-05T00:00:04Z"
    report["observed_at"] = "2026-12-05T00:00:07Z"
    for i, read in enumerate(report["read_timeline"], 4):
        read["started_at"] = f"2026-12-05T00:00:0{i}Z"
        read["completed_at"] = f"2026-12-05T00:00:0{i+1}Z"
    slices = read_json(base64.b64decode(capture["endpoint_slices_raw"]))
    item = slices["items"][0]
    item["metadata"]["ownerReferences"][0]["controller"] = True
    item["endpoints"][0]["nodeName"] = "gpu-worker"
    # Match real Kubernetes EndpointSlice controller wire shape: it omits
    # optional ObjectReference.apiVersion for Pod references.
    item["endpoints"][0]["targetRef"] = {"kind": "Pod", "namespace": "demo",
                                         "name": "synthetic-infer", "uid": "synthetic-infer-uid"}
    bind_slices(capture, slices)
    return capture, slices


def verify(cli):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env.update(PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")
    with TemporaryDirectory(prefix="sre-ccp-gpu-smoke-") as name:
        work = Path(name)
        gpu, endpoint = work / "gpu.json", work / "endpoint.json"
        def call(args, *, denied=False):
            result = subprocess.run([str(cli), *map(str, args)], cwd=work, env=env,
                                    capture_output=True, timeout=15)
            if denied:
                require(result.returncode == 2 and not result.stdout, "GPU evidence rejection failed")
                return
            require(result.returncode == 0 and not result.stderr, "GPU context command failed")
            return read_json(result.stdout)
        fixture = call(["demo-endpoint", "--case", "readiness", "--format", "fixture"])
        capture, slices = synthetic_endpoint(fixture)
        gp = write_json(gpu, synthetic_gpu())
        ep = write_json(endpoint, capture)
        scope = ["--producer-sha", SHA, "--node", "gpu-worker", "--node-uid",
                 "synthetic-node-uid", "--namespace", "demo", "--as-of", NOW]
        summary = call(["render-ccp-gpu-capture", gpu, "--sha256", gp, *scope])
        require(summary["native"]["sampled_device_count"] == 1
                and summary["references"]["plugin_reference_count"] == 1
                and summary["references"]["claim_reference_count"] == 1
                and summary["source_authenticated"] is False and summary["execution_authorized"] is False,
                "unexpected standalone GPU summary")
        base = ["render-endpoint-capture", endpoint, "--format", "rca-json"]
        attach = ["--ccp-gpu-capture", gpu, "--endpoint-sha256", ep, "--gpu-sha256", gp,
                  "--gpu-producer-sha", SHA, "--gpu-node", "gpu-worker", "--gpu-node-uid",
                  "synthetic-node-uid", "--gpu-namespace", "demo", "--gpu-as-of", NOW]
        baseline = call(base)
        report = call(base + attach)
        context = report.pop("ccp_gpu_context")
        require(canonical_json(report) == canonical_json(baseline), "GPU context altered baseline RCA")
        chain = context["reported_reference_chain"]
        require(chain["status"] == "REPORTED_POD_REFERENCE_MATCH"
                and chain["matched_pod_count"] == chain["matched_plugin_reference_count"]
                == chain["matched_claim_reference_count"] == 1, "unexpected reported identity match")
        require(all(context[k] is False for k in ("same_cluster_verified", "service_to_node_verified",
                "service_to_gpu_verified", "source_authenticated", "independently_verified",
                "root_cause_verified", "business_impact_verified", "recovery_verified",
                "collection_authorized", "capacity_authority", "execution_authorized")),
                "GPU context promoted unverified authority")
        require(chain["physical_gpu_mapping_verified"] is False and chain["complete_occupancy_known"] is False,
                "reported references promoted to physical mapping or occupancy")
        encoded = canonical_json(context)
        require(all(value not in encoded for value in (UUID, '"synthetic-infer"', "synthetic-infer-uid",
                "synthetic-opaque-device", "synthetic-claim")), "private reference exposed")
        wrong = attach.copy()
        wrong[wrong.index("--gpu-sha256") + 1] = "0" * 64
        call(base + wrong, denied=True)
        wrong = attach.copy()
        wrong[wrong.index("--endpoint-sha256") + 1] = "0" * 64
        call(base + wrong, denied=True)
        # Missing identity must not establish a positive match. An explicit
        # conflicting identity must reject even when the new bytes are pinned.
        del slices["items"][0]["endpoints"][0]["targetRef"]["uid"]
        bind_slices(capture, slices)
        attach[attach.index("--endpoint-sha256") + 1] = write_json(endpoint, capture)
        unknown = call(base + attach)["ccp_gpu_context"]["reported_reference_chain"]
        require(type(unknown["matched_pod_count"]) is int and unknown["matched_pod_count"] == 0 and unknown["status"] == "NO_REPORTED_MATCH",
                "missing identity yielded a match")
        slices["items"][0]["endpoints"][0]["targetRef"]["uid"] = "conflicting-uid"
        bind_slices(capture, slices)
        attach[attach.index("--endpoint-sha256") + 1] = write_json(endpoint, capture)
        call(base + attach, denied=True)
        return {"status": "PASS", "synthetic": True, "production_eligible": False,
                "reference_match": "REPORTED_POD_REFERENCE_MATCH", "matched_pods": 1,
                "matched_plugin_references": 1, "matched_claim_references": 1,
                "baseline_rca_unchanged": True, "negative_cases": 3,
                "missing_identity_case": "NO_REPORTED_MATCH", "source_authenticated": False,
                "execution_authorized": False, "physical_gpu_mapping_verified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", required=True, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.cli.resolve(strict=True)), sort_keys=True))
        return 0
    except (ValueError, OSError, KeyError, TypeError, IndexError, subprocess.SubprocessError):
        print("UNKNOWN: installed synthetic CCP GPU context smoke rejected", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
