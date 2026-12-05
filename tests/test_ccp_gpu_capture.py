import copy
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from agentic_aiops.ccp_gpu_capture import summarize_ccp_gpu_capture
from agentic_aiops.demo_endpoint import export_demo_fixture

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


class GPUIncidentContextTests(unittest.TestCase):
    """Real Python CLI subprocesses; both archives are synthetic fixtures."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.endpoint_path = Path(tmp.name) / "endpoint.json"
        self.gpu_path = Path(tmp.name) / "gpu.json"
        self.topology_path = Path(tmp.name) / "topology.json"
        f = export_demo_fixture("readiness")
        self.endpoint = json.loads(json.dumps(f["capture"]).replace("2026-01-01T", "2026-12-05T"))
        self.gpu = json.loads(json.dumps(fixture()).replace('"models"', '"demo"'))
        self.topology_path.write_text(json.dumps(f["topology"]))
        self.base = [sys.executable, "-m", "agentic_aiops.cli", "render-endpoint-capture",
                     str(self.endpoint_path), "--format", "rca-json",
                     "--topology-snapshot", str(self.topology_path)]

    def command(self):
        endpoint_raw = json.dumps(self.endpoint).encode()
        gpu_raw = json.dumps(self.gpu).encode()
        self.endpoint_path.write_bytes(endpoint_raw)
        self.gpu_path.write_bytes(gpu_raw)
        return self.base + ["--ccp-gpu-capture", str(self.gpu_path),
                            "--endpoint-sha256", hashlib.sha256(endpoint_raw).hexdigest(),
                            "--gpu-sha256", hashlib.sha256(gpu_raw).hexdigest(),
                            "--gpu-producer-sha", SHA, "--gpu-node", "gpu-worker",
                            "--gpu-node-uid", "node-uid", "--gpu-namespace", "demo",
                            "--gpu-as-of", NOW]

    def run_cli(self, command):
        return subprocess.run(command, capture_output=True, text=True, check=False)

    def assert_denied(self, command):
        result = self.run_cli(command)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")

    def bind_endpoint_reference(self, **ref_overrides):
        """Synthetic matching endpoint read overlaps the CCP reference read."""
        report = self.endpoint["report"]
        report["collection_started_at"] = "2026-12-05T00:00:04Z"
        report["observed_at"] = "2026-12-05T00:00:07Z"
        for i, read in enumerate(report["read_timeline"], 4):
            read["started_at"] = f"2026-12-05T00:00:0{i}Z"
            read["completed_at"] = f"2026-12-05T00:00:0{i+1}Z"
        slices = json.loads(base64.b64decode(self.endpoint["endpoint_slices_raw"]))
        item = slices["items"][0]
        item["metadata"]["ownerReferences"][0]["controller"] = True
        item["endpoints"][0]["nodeName"] = "gpu-worker"
        item["endpoints"][0]["targetRef"] = {
            "apiVersion": "v1", "kind": "Pod", "namespace": "demo",
            "name": "infer", "uid": "pod-uid", **ref_overrides,
        }
        self.write_slices(slices)
        return slices

    def write_slices(self, slices):
        raw = json.dumps(slices).encode()
        digest = hashlib.sha256(raw).hexdigest()
        self.endpoint["endpoint_slices_raw"] = base64.b64encode(raw).decode()
        self.endpoint["report"]["endpoint_slices_sha256"] = digest
        self.endpoint["report"]["read_timeline"][1]["response_sha256"] = digest

    def context(self):
        run = self.run_cli(self.command())
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)["ccp_gpu_context"]

    def test_reported_reference_chain_matches_without_attribution(self):
        slices = self.bind_endpoint_reference()
        # Same Pod may appear in multiple addresses/slices, never count twice.
        slices["items"][0]["endpoints"].append(copy.deepcopy(slices["items"][0]["endpoints"][0]))
        self.write_slices(slices)
        context = self.context()
        chain = context["reported_reference_chain"]
        self.assertEqual(chain["status"], "REPORTED_POD_REFERENCE_MATCH")
        self.assertEqual(chain["matched_pod_count"], 1)
        self.assertEqual(chain["matched_plugin_reference_count"], 1)
        self.assertEqual(chain["matched_claim_reference_count"], 0)
        self.assertNotIn("pod-uid", json.dumps(context))
        self.assertNotIn('"infer"', json.dumps(context))
        self.assertNotIn(UUID, json.dumps(context))
        self.assertIs(context["same_cluster_verified"], False)
        self.assertIs(context["service_to_gpu_verified"], False)
        self.assertIs(chain["physical_gpu_mapping_verified"], False)
        self.assertIs(context["execution_authorized"], False)

    def test_only_matched_pod_references_count_including_dra(self):
        self.bind_endpoint_reference()
        refs = self.gpu["observation"]["references"]
        refs["Snapshot"]["ClaimReferences"] = [
            {"Namespace": "demo", "Pod": "infer", "Container": "engine",
             "ClaimNamespace": "demo", "ClaimName": "inference-claim"},
            {"Namespace": "demo", "Pod": "unrelated", "Container": "engine",
             "ClaimNamespace": "demo", "ClaimName": "other-claim"},
        ]
        other = copy.deepcopy(refs["Pods"][0])
        other.update(Name="unrelated", UID="unrelated-uid")
        refs["Pods"].append(other)
        chain = self.context()["reported_reference_chain"]
        self.assertEqual(chain["matched_pod_count"], 1)
        self.assertEqual(chain["matched_plugin_reference_count"], 1)
        self.assertEqual(chain["matched_claim_reference_count"], 1)
        self.assertNotIn("inference-claim", json.dumps(chain))
        self.assertNotIn("unrelated", json.dumps(chain))
        self.assertIs(chain["complete_occupancy_known"], False)

    def test_missing_uid_node_or_service_owner_never_promotes(self):
        for missing in ("uid", "nodeName", "ownerReferences"):
            with self.subTest(missing=missing):
                slices = self.bind_endpoint_reference()
                item = slices["items"][0]
                if missing == "uid":
                    del item["endpoints"][0]["targetRef"]["uid"]
                elif missing == "nodeName":
                    del item["endpoints"][0]["nodeName"]
                else:
                    del item["metadata"]["ownerReferences"]
                    item["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"] = "manual"
                self.write_slices(slices)
                chain = self.context()["reported_reference_chain"]
                self.assertEqual(chain["matched_pod_count"], 0)
                self.assertNotEqual(chain["status"], "REPORTED_POD_REFERENCE_MATCH")

    def test_explicit_identity_conflicts_and_aliases_rejected(self):
        for change in ("uid", "name", "nodeName", "Uid", "namespace"):
            with self.subTest(change=change):
                slices = self.bind_endpoint_reference()
                endpoint = slices["items"][0]["endpoints"][0]
                if change == "nodeName":
                    endpoint[change] = "other-node"
                else:
                    endpoint["targetRef"][change] = "other"
                self.write_slices(slices)
                self.assert_denied(self.command())

    def test_interval_or_read_digest_mismatch_no_positive_match(self):
        self.bind_endpoint_reference()
        report = self.endpoint["report"]
        report["read_timeline"][1]["completed_at"] = "2026-12-05T00:00:04.999999999Z"
        report["read_timeline"][1]["started_at"] = "2026-12-05T00:00:04Z"
        chain = self.context()["reported_reference_chain"]
        self.assertNotEqual(chain["status"], "REPORTED_POD_REFERENCE_MATCH")
        self.assertEqual(chain["matched_pod_count"], 0)
        self.bind_endpoint_reference()
        report["read_timeline"][1]["response_sha256"] = "0"*64
        self.assertEqual(self.context()["reported_reference_chain"]["matched_pod_count"], 0)
        for key, value in (("response_resource_version", "other"),
                           ("request_label_selector", "other"),
                           ("request_consistency", "UNKNOWN")):
            with self.subTest(key=key):
                # Restore the read record to the fixture's original values.
                ref = export_demo_fixture("readiness")["capture"]["report"]["read_timeline"][1]
                report["read_timeline"][1].update(ref)
                self.bind_endpoint_reference()
                report["read_timeline"][1][key] = value
                self.assertEqual(self.context()["reported_reference_chain"]["matched_pod_count"], 0)

    def test_attached_context_leaves_existing_rca_identical(self):
        command = self.command()
        baseline = self.run_cli(self.base)
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        run = self.run_cli(command)
        self.assertEqual(run.returncode, 0, run.stderr)
        report = json.loads(run.stdout)
        context = report.pop("ccp_gpu_context")
        self.assertEqual(report, json.loads(baseline.stdout))
        self.assertEqual(context["schema_version"], "sre.ccp-gpu-incident-context/v1")
        self.assertEqual(context["endpoint_capture_sha256"], report["endpoint_observation"]["capture_sha256"])
        self.assertEqual(context["gpu_observation"]["archive_sha256"], command[command.index("--gpu-sha256") + 1])
        self.assertEqual(context["association"], "REPORTED_NAMESPACE_AND_TIME_WINDOW_ONLY")
        self.assertEqual(context["native_metrics_scope"], "HOST_WIDE_REPORTED_NOT_TENANT_ATTRIBUTED")
        self.assertIs(context["reported_time_windows_overlap"], True)
        for key in ("same_cluster_verified", "service_to_node_verified", "service_to_gpu_verified",
                    "source_authenticated", "independently_verified", "root_cause_verified",
                    "business_impact_verified", "recovery_verified", "collection_authorized",
                    "capacity_authority", "execution_authorized"):
            self.assertIs(context[key], False)
        self.assertNotIn(UUID, json.dumps(context))
        self.assertNotIn("opaque-device", json.dumps(context))

    def test_all_pins_and_rca_format_required(self):
        command = self.command()
        for flag in ("--endpoint-sha256", "--gpu-sha256", "--gpu-producer-sha",
                     "--gpu-node", "--gpu-node-uid", "--gpu-namespace", "--gpu-as-of",
                     "--ccp-gpu-capture"):
            i = command.index(flag)
            with self.subTest(flag=flag):
                self.assert_denied(command[:i] + command[i+2:])
        summary = command.copy()
        summary[summary.index("--format") + 1] = "summary"
        # Remove topology so this exercise reaches the GPU-specific format gate.
        i = summary.index("--topology-snapshot")
        self.assert_denied(summary[:i] + summary[i+2:])

    def test_wrong_pins_or_scope_no_partial_rca(self):
        for flag, value in (("--endpoint-sha256", "0"*64), ("--gpu-sha256", "0"*64),
                            ("--gpu-producer-sha", "0"*40), ("--gpu-node", "other"),
                            ("--gpu-node-uid", "other"), ("--gpu-namespace", "other")):
            with self.subTest(flag=flag):
                command = self.command()
                command[command.index(flag)+1] = value
                self.assert_denied(command)
        # A valid GPU archive from another namespace still cannot be co-displayed.
        self.gpu = fixture()
        command = self.command()
        command[command.index("--gpu-namespace")+1] = "models"
        self.assert_denied(command)

    def test_temporal_gate_disjoint_reversed_future_stale_and_precision(self):
        for start, finish in (
            ("2026-12-05T00:00:07Z", "2026-12-05T00:00:09Z"),
            ("2026-12-05T00:00:03Z", "2026-12-05T00:00:01Z"),
            ("2026-12-05T00:00:00Z", "2026-12-05T00:01:01Z"),
            ("2026-12-04T23:55:59Z", "2026-12-05T00:00:03Z"),
            ("2026-12-05T00:00:00Z", "2026-12-05T00:00:00.999999999Z"),
            ("not-a-timestamp", "2026-12-05T00:00:03Z"),
        ):
            with self.subTest(start=start, finish=finish):
                self.endpoint["report"]["collection_started_at"] = start
                self.endpoint["report"]["observed_at"] = finish
                self.assert_denied(self.command())

    def test_tamper_after_pin_rejected(self):
        command = self.command()
        self.endpoint_path.write_bytes(self.endpoint_path.read_bytes() + b" ")
        self.assert_denied(command)
        command = self.command()
        self.gpu_path.write_bytes(self.gpu_path.read_bytes() + b" ")
        self.assert_denied(command)


if __name__ == "__main__":
    unittest.main()
