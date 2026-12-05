"""Explicitly synthetic CCP wire fixture shared by offline and controller tests."""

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
