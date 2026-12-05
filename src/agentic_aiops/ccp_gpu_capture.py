"""Read-only summary of a pinned CCP scoped-node GPU archive.

The producer reports unsigned local observations. This consumer checks a narrow
wire contract and independent caller pins; it cannot authenticate the source,
prove physical identity, establish live health/capacity or authorize actions.
"""
from __future__ import annotations

import calendar
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re

from .endpoint_input import read_bounded_input
from .endpoint_report import _unique_object

MAX_CAPTURE_BYTES = 10 << 20
MAX_DEVICES = 4096
MAX_REFERENCES = 65536
MIB = 1 << 20
NANO = 10**9
UUID = re.compile(r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
STAMP = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z")


def _require(condition):
    if not condition:
        raise ValueError("invalid or unbound CCP GPU observation")


def _record(value, fields):
    _require(type(value) is dict and set(value) == set(fields.split()))
    return value


def _identifier(value):
    _require(type(value) is str and re.fullmatch(r"[!-~]{1,253}", value) is not None)
    return value


def _dns_name(value, *, label=False):
    _identifier(value)
    parts = value.split(".")
    _require(not label or len(parts) == 1)
    _require(all(len(part) <= 63 and re.fullmatch(
        r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", part) is not None for part in parts))


def _uint(value, maximum=(1 << 64) - 1):
    _require(type(value) is int and 0 <= value <= maximum)
    return value


def _optional_uint(value, maximum):
    return None if value is None else _uint(value, maximum)


def _timestamp(value):
    _require(type(value) is str)
    match = STAMP.fullmatch(value)
    _require(match is not None)
    second = calendar.timegm(datetime.fromisoformat(match[1]).timetuple())
    _require(second > -62135596800)
    return second * NANO + int((match[2] or "").ljust(9, "0"))


def _rows(value, maximum, *, nonempty=False):
    if value is None and not nonempty:
        return []
    _require(type(value) is list and len(value) <= maximum and (not nonempty or value))
    return value


def _snapshot(value, *, native):
    snap = _record(value, "StartedAt FinishedAt Devices")
    start, finish = _timestamp(snap["StartedAt"]), _timestamp(snap["FinishedAt"])
    _require(start <= finish)
    devices = {}
    for row in _rows(snap["Devices"], MAX_DEVICES, nonempty=True):
        fields = ("UUID TotalBytes UsedBytes TemperatureC VolatileUncorrectedECC "
                  "GPUUtilizationPercent MemoryActivityPercent" if native else "UUID TotalMiB UsedMiB")
        d = _record(row, fields)
        uid = _identifier(d["UUID"])
        _require(UUID.fullmatch(uid) is not None and uid not in devices)
        total, used = (_uint(d["TotalBytes"]), _uint(d["UsedBytes"])) if native else (
            _uint(d["TotalMiB"], ((1 << 64) - 1) // MIB), _uint(d["UsedMiB"]))
        _require(0 < total and used <= total)
        if native:
            _optional_uint(d["TemperatureC"], (1 << 32) - 1)
            _optional_uint(d["VolatileUncorrectedECC"], (1 << 64) - 1)
            gpu = _optional_uint(d["GPUUtilizationPercent"], 100)
            mem = _optional_uint(d["MemoryActivityPercent"], 100)
            _require((gpu is None) == (mem is None))
        devices[uid] = d
    return start, finish, devices


def _reference_summary(refs, *, node, node_uid, namespace):
    r = _record(refs, "Namespace NodeUID NodeResourceVersion Snapshot Pods")
    _require(r["Namespace"] == namespace and r["NodeUID"] == node_uid)
    _identifier(r["NodeResourceVersion"])
    snap = _record(r["Snapshot"], "StartedAt FinishedAt PluginAssignments ClaimReferences")
    start, finish = _timestamp(snap["StartedAt"]), _timestamp(snap["FinishedAt"])
    _require(start <= finish)
    plugins = _rows(snap["PluginAssignments"], MAX_REFERENCES)
    claims = _rows(snap["ClaimReferences"], MAX_REFERENCES - len(plugins))
    pods, uids = set(), set()
    for row in _rows(r["Pods"], 1000):
        p = _record(row, "Namespace Name UID ResourceVersion NodeName Deleting")
        _require(p["Namespace"] == namespace and p["NodeName"] == node and p["Deleting"] is False)
        name, uid = _identifier(p["Name"]), _identifier(p["UID"])
        _dns_name(name)
        _identifier(p["ResourceVersion"])
        _require(name not in pods and uid not in uids)
        pods.add(name)
        uids.add(uid)
    referenced = set()
    for rows, fields in ((plugins, "Namespace Pod Container ResourceName DeviceID"),
                         (claims, "Namespace Pod Container ClaimNamespace ClaimName")):
        seen = set()
        for row in rows:
            item = _record(row, fields)
            values = tuple(_identifier(item[key]) for key in fields.split())
            _require(values not in seen and item["Namespace"] == namespace and item["Pod"] in pods)
            if "ClaimNamespace" in item:
                _require(item["ClaimNamespace"] == namespace)
            seen.add(values)
            referenced.add(item["Pod"])
    _require(referenced == pods)
    return start, finish, {
        "state": "POSITIVE_REFERENCES_REPORTED" if plugins or claims else "NO_POSITIVE_REFERENCES_REPORTED",
        "plugin_reference_count": len(plugins),
        "claim_reference_count": len(claims),
        "reported_pod_count": len(pods),
        "complete_occupancy_known": False,
    }


def _max_reported(devices, field):
    return max((d[field] for d in devices if d[field] is not None), default=None)


def summarize_ccp_gpu_capture(path: str | Path, *, sha256: str, producer_sha: str,
                              node: str, node_uid: str, namespace: str, as_of: str) -> dict:
    """Return an unverified aggregate only after archive and scope pin checks.

    as_of is an independent evaluation clock for historical replay, not a
    declaration that the archive represents current reality. A five-minute
    observation age is allowed relative to that clock, with no future samples.
    """
    _require(type(sha256) is str and re.fullmatch(r"[0-9a-f]{64}", sha256) is not None)
    _require(type(producer_sha) is str and re.fullmatch(r"[0-9a-f]{40}", producer_sha) is not None)
    _dns_name(node)
    _identifier(node_uid)
    _dns_name(namespace, label=True)
    clock = _timestamp(as_of)
    raw = read_bounded_input(path, MAX_CAPTURE_BYTES)
    _require(hashlib.sha256(raw).hexdigest() == sha256)
    def reject_constant(_):
        raise ValueError("nonfinite JSON value")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=reject_constant)
    d = _record(data, "schema build observation api_node_pinned namespace_scoped local_host_attested signed capacity_authority")
    _require(d["schema"] == "ccp.scoped-node-gpu-observation.v1")
    _require(type(d["build"]) is str and re.fullmatch(
        r"compute-control-panel [!-~]+ \(commit " + producer_sha + r", built [!-~]+\)", d["build"]) is not None)
    _require(d["api_node_pinned"] is True and d["namespace_scoped"] is True)
    _require(all(d[key] is False for key in ("local_host_attested", "signed", "capacity_authority")))
    observation = _record(d["observation"], "node_name native references")
    _require(observation["node_name"] == node)
    native = _record(observation["native"], "nvml nvidia_smi")
    n1, n2, nvml = _snapshot(native["nvml"], native=True)
    s1, s2, smi = _snapshot(native["nvidia_smi"], native=False)
    r1, r2, refs = _reference_summary(observation["references"], node=node, node_uid=node_uid, namespace=namespace)
    _require(n1 <= n2 <= s1 <= s2 <= r1 <= r2 <= clock)
    _require(r2 - n1 <= 30 * NANO and clock - n1 <= 300 * NANO)
    _require(nvml.keys() == smi.keys())
    _require(all(abs(d["TotalBytes"] - smi[uid]["TotalMiB"] * MIB) <= MIB for uid, d in nvml.items()))
    devices = list(nvml.values())
    ecc = [d["VolatileUncorrectedECC"] for d in devices if d["VolatileUncorrectedECC"] is not None]
    return {
        "schema_version": "sre.ccp-gpu-capture-summary/v1",
        "archive_sha256": sha256,
        "reported_producer_sha": producer_sha,
        "scope": {"node": node, "node_uid": node_uid, "namespace": namespace},
        "reported_capture_started_at": native["nvml"]["StartedAt"],
        "reported_capture_finished_at": observation["references"]["Snapshot"]["FinishedAt"],
        "as_of": as_of,
        "native": {
            "sampled_device_count": len(devices),
            "nvml_memory_total_bytes": sum(d["TotalBytes"] for d in devices),
            "nvml_memory_used_bytes": sum(d["UsedBytes"] for d in devices),
            "smi_memory_used_mib": sum(d["UsedMiB"] for d in smi.values()),
            "max_reported_temperature_c": _max_reported(devices, "TemperatureC"),
            "max_reported_gpu_utilization_percent": _max_reported(devices, "GPUUtilizationPercent"),
            "max_reported_memory_activity_percent": _max_reported(devices, "MemoryActivityPercent"),
            "ecc_reporting_device_count": len(ecc),
            "devices_with_reported_uncorrected_ecc": sum(v > 0 for v in ecc) if ecc else None,
        },
        "references": refs,
        "source_authenticated": False,
        "independently_verified": False,
        "root_cause_verified": False,
        "physical_gpu_mapping_verified": False,
        "live_observation": False,
        "capacity_authority": False,
        "execution_authorized": False,
    }


def build_ccp_gpu_context(endpoint_summary: dict, path: str | Path, *,
                          endpoint_sha256: str, sha256: str, producer_sha: str,
                          node: str, node_uid: str, namespace: str, as_of: str) -> dict:
    """Co-display independently pinned archives, never join Service to GPU.

    The Endpoint summary must come from the local archive renderer. Its
    classification remains a reported claim, not native Oracle replay.
    """
    _require(type(endpoint_sha256) is str
             and re.fullmatch(r"[0-9a-f]{64}", endpoint_sha256) is not None)
    _require(endpoint_summary["capture_sha256"] == endpoint_sha256)
    _require(endpoint_summary["target"]["namespace"] == namespace)
    clock = _timestamp(as_of)
    start = _timestamp(endpoint_summary["reported_collection_started_at"])
    finish = _timestamp(endpoint_summary["reported_observed_at"])
    _require(start <= finish <= clock and clock - start <= 300 * NANO)
    gpu = summarize_ccp_gpu_capture(path, sha256=sha256, producer_sha=producer_sha,
                                    node=node, node_uid=node_uid, namespace=namespace,
                                    as_of=as_of)
    gpu_start = _timestamp(gpu["reported_capture_started_at"])
    gpu_finish = _timestamp(gpu["reported_capture_finished_at"])
    _require(max(start, gpu_start) <= min(finish, gpu_finish))
    return {
        "schema_version": "sre.ccp-gpu-incident-context/v1",
        "endpoint_capture_sha256": endpoint_sha256,
        "gpu_observation": gpu,
        "association": "REPORTED_NAMESPACE_AND_TIME_WINDOW_ONLY",
        "reported_namespace_matches": True,
        "reported_time_windows_overlap": True,
        "same_cluster_verified": False,
        "service_to_node_verified": False,
        "service_to_gpu_verified": False,
        "native_metrics_scope": "HOST_WIDE_REPORTED_NOT_TENANT_ATTRIBUTED",
        "source_authenticated": False,
        "independently_verified": False,
        "root_cause_verified": False,
        "business_impact_verified": False,
        "recovery_verified": False,
        "collection_authorized": False,
        "capacity_authority": False,
        "execution_authorized": False,
    }
