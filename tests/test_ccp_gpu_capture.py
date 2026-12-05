import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from agentic_aiops.ccp_gpu_capture import summarize_ccp_gpu_capture

SHA = "6aa4785b8686edde79a3b9a1e5320205703b57fe"
UUID = "GPU-00000000-0000-0000-0000-000000000001"
NOW = "2026-12-05T00:01:00Z"


def fixture():
    # Synthetic wire fixture based on the pinned CCP Go structs, not a live capture.
    def snap(start, finish, device):
        return {"StartedAt": start, "FinishedAt": finish, "Devices": [device]}
    t = lambda s: f"2026-12-05T00:00:{s:02d}Z"
    return {
        "schema": "ccp.scoped-node-gpu-observation.v1",
        "build": f"compute-control-panel (devel) (commit {SHA}, built unknown)",
        "api_node_pinned": True, "namespace_scoped": True,
        "local_host_attested": False, "signed": False, "capacity_authority": False,
        "observation": {
            "node_name": "gpu-worker",
            "native": {
                "nvml": snap(t(1), t(2), {"UUID": UUID, "TotalBytes": 64 << 30,
                    "UsedBytes": 63 << 30, "TemperatureC": 0,
                    "VolatileUncorrectedECC": None, "GPUUtilizationPercent": 0,
                    "MemoryActivityPercent": 0}),
                "nvidia_smi": snap(t(3), t(4), {"UUID": UUID, "TotalMiB": 65536,
                    "UsedMiB": 64000}),
            },
            "references": {
                "Namespace": "models", "NodeUID": "node-uid", "NodeResourceVersion": "123",
                "Snapshot": {"StartedAt": t(5), "FinishedAt": t(6),
                    "PluginAssignments": [{"Namespace": "models", "Pod": "infer", "Container": "engine",
                        "ResourceName": "nvidia.com/gpu", "DeviceID": "opaque-device"}],
                    "ClaimReferences": None},
                "Pods": [{"Namespace": "models", "Name": "infer", "UID": "pod-uid",
                    "ResourceVersion": "125", "NodeName": "gpu-worker", "Deleting": False}],
            },
        },
    }


class CCPGPUCaptureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "capture.json"

    def run_capture(self, obj, **overrides):
        return self.run_raw(json.dumps(obj).encode(), **overrides)

    def run_raw(self, raw, **overrides):
        self.path.write_bytes(raw)
        args = dict(sha256=hashlib.sha256(raw).hexdigest(), producer_sha=SHA,
                    node="gpu-worker", node_uid="node-uid", namespace="models", as_of=NOW)
        args.update(overrides)
        return summarize_ccp_gpu_capture(self.path, **args)

    def test_positive_scope_and_aggregate_only(self):
        got = self.run_capture(fixture())
        self.assertEqual(got["schema_version"], "sre.ccp-gpu-capture-summary/v1")
        self.assertEqual(got["native"]["nvml_memory_used_bytes"], 63 << 30)
        self.assertEqual(got["native"]["max_reported_temperature_c"], 0)
        self.assertEqual(got["native"]["max_reported_gpu_utilization_percent"], 0)
        self.assertIsNone(got["native"]["devices_with_reported_uncorrected_ecc"])
        self.assertEqual(got["references"]["plugin_reference_count"], 1)
        self.assertEqual(got["references"]["reported_pod_count"], 1)
        for key in ("source_authenticated", "root_cause_verified", "capacity_authority",
                    "execution_authorized", "physical_gpu_mapping_verified", "live_observation"):
            self.assertIs(got[key], False)
        self.assertNotIn("opaque-device", json.dumps(got))
        self.assertNotIn(UUID, json.dumps(got))

    def test_empty_references_are_unknown_not_free(self):
        f = fixture()
        refs = f["observation"]["references"]
        refs["Snapshot"]["PluginAssignments"] = None
        refs["Pods"] = []
        r = self.run_capture(f)["references"]
        self.assertEqual(r["state"], "NO_POSITIVE_REFERENCES_REPORTED")
        self.assertEqual(r["plugin_reference_count"], 0)
        self.assertNotIn("free_gpu_count", r)

    def test_independent_pins(self):
        for kw in ({"sha256": "0"*64}, {"producer_sha":"1"*40}, {"node":"other"},
                   {"node_uid":"other"}, {"namespace":"other"}, {"as_of":"2026-12-05T00:20:00Z"},
                   {"as_of":"2026-12-05T00:00:05Z"}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.run_capture(fixture(), **kw)

    def test_reject_forgery_and_inconsistent_wire(self):
        paths = [
            (("signed",), True),
            (("capacity_authority",), True),
            (("observation","references","Pods",0,"Deleting"), True),
            (("observation","references","Pods",0,"Namespace"), "foreign"),
            (("observation","references","Snapshot","PluginAssignments",0,"Pod"), "other"),
            (("observation","native","nvml","Devices",0,"UsedBytes"), 1<<70),
            (("observation","native","nvml","Devices",0,"GPUUtilizationPercent"), None),
            (("observation","native","nvidia_smi","Devices",0,"TotalMiB"), 64000),
            (("observation","native","nvidia_smi","Devices",0,"UUID"), "GPU-00000000-0000-0000-0000-000000000002"),
            (("observation","native","nvidia_smi","StartedAt"), "2026-12-05T00:00:01Z"),
            (("observation","references","Snapshot","FinishedAt"), "2026-12-05T00:00:45Z"),
        ]
        for path, value in paths:
            f = fixture()
            item = f
            for k in path[:-1]:
                item = item[k]
            item[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.run_capture(f)

    def test_duplicate_and_alias_rejected(self):
        raw = json.dumps(fixture()).encode()
        with self.assertRaises(ValueError):
            self.run_raw(raw.replace(b'"signed": false', b'"signed": true, "signed": false'))
        with self.assertRaises(ValueError):
            self.run_raw(raw.replace(b'"signed": false', b'"Signed": false'))
        f = fixture()
        rows = f["observation"]["references"]["Snapshot"]["PluginAssignments"]
        rows.append(copy.deepcopy(rows[0]))
        with self.assertRaises(ValueError):
            self.run_capture(f)

    def test_claim_and_shared_reference_counts_not_devices(self):
        f = fixture()
        refs = f["observation"]["references"]
        refs["Snapshot"]["ClaimReferences"] = [{"Namespace": "models", "Pod": "infer",
            "Container": "engine", "ClaimNamespace": "models", "ClaimName": "gpu-claim"}]
        second = copy.deepcopy(refs["Snapshot"]["PluginAssignments"][0])
        second["Container"] = "sidecar"
        refs["Snapshot"]["PluginAssignments"].append(second)
        r = self.run_capture(f)
        self.assertEqual(r["references"]["plugin_reference_count"], 2)
        self.assertEqual(r["references"]["claim_reference_count"], 1)
        self.assertEqual(r["native"]["sampled_device_count"], 1)
        self.assertIs(r["references"]["complete_occupancy_known"], False)
        refs["Snapshot"]["ClaimReferences"][0]["ClaimNamespace"] = "other"
        with self.assertRaises(ValueError):
            self.run_capture(f)

    def test_nanosecond_temporal_order_and_nonfinite(self):
        f = fixture()
        f["observation"]["native"]["nvml"]["FinishedAt"] = "2026-12-05T00:00:03.000000002Z"
        f["observation"]["native"]["nvidia_smi"]["StartedAt"] = "2026-12-05T00:00:03.000000001Z"
        with self.assertRaises(ValueError):
            self.run_capture(f)
        raw = json.dumps(fixture()).encode()
        with self.assertRaises(ValueError):
            self.run_raw(raw.replace(b'"TemperatureC": 0', b'"TemperatureC": NaN'))

    def test_regular_file_only_no_symlink(self):
        raw = json.dumps(fixture()).encode()
        target = self.path.with_name("other.json")
        target.write_bytes(raw)
        self.path.symlink_to(target)
        with self.assertRaises(OSError):
            summarize_ccp_gpu_capture(self.path, sha256=hashlib.sha256(raw).hexdigest(),
                producer_sha=SHA, node="gpu-worker", node_uid="node-uid",
                namespace="models", as_of=NOW)

    def test_cli_real_process_and_fail_closed(self):
        raw = json.dumps(fixture()).encode()
        self.path.write_bytes(raw)
        cmd = [sys.executable, "-m", "agentic_aiops.cli", "render-ccp-gpu-capture",
               str(self.path), "--sha256", hashlib.sha256(raw).hexdigest(),
               "--producer-sha", SHA, "--node", "gpu-worker", "--node-uid", "node-uid",
               "--namespace", "models", "--as-of", NOW]
        p = subprocess.run(cmd, capture_output=True, text=True, check=False, env=os.environ.copy())
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["references"]["plugin_reference_count"], 1)
        self.path.write_bytes(raw + b" ")
        denied = subprocess.run(cmd, capture_output=True, text=True, check=False, env=os.environ.copy())
        self.assertEqual(denied.returncode, 2)
        self.assertEqual(denied.stdout, "")
        self.assertIn("UNKNOWN", denied.stderr)


if __name__ == "__main__":
    unittest.main()
