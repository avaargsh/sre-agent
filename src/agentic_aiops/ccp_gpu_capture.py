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
from .endpoint_report import _load_endpoint_capture, _unique_object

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
    pods, uids = {}, set()
    for row in _rows(r["Pods"], 1000):
        p = _record(row, "Namespace Name UID ResourceVersion NodeName Deleting")
        _require(p["Namespace"] == namespace and p["NodeName"] == node and p["Deleting"] is False)
        name, uid = _identifier(p["Name"]), _identifier(p["UID"])
        _dns_name(name)
        _identifier(p["ResourceVersion"])
        _require(name not in pods and uid not in uids)
        pods[name] = {"uid": uid, "plugin": 0, "claim": 0}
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
            pods[item["Pod"]]["claim" if "ClaimNamespace" in item else "plugin"] += 1
            seen.add(values)
            referenced.add(item["Pod"])
    _require(referenced == pods.keys())
    return start, finish, {
        "state": "POSITIVE_REFERENCES_REPORTED" if plugins or claims else "NO_POSITIVE_REFERENCES_REPORTED",
        "plugin_reference_count": len(plugins),
        "claim_reference_count": len(claims),
        "reported_pod_count": len(pods),
        "complete_occupancy_known": False,
    }, pods


def _max_reported(devices, field):
    return max((d[field] for d in devices if d[field] is not None), default=None)


def _load_ccp_gpu_capture(path: str | Path, *, sha256: str, producer_sha: str,
                          node: str, node_uid: str, namespace: str, as_of: str) -> tuple:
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
    r1, r2, refs, pods = _reference_summary(observation["references"], node=node, node_uid=node_uid, namespace=namespace)
    _require(n1 <= n2 <= s1 <= s2 <= r1 <= r2 <= clock)
    _require(r2 - n1 <= 30 * NANO and clock - n1 <= 300 * NANO)
    _require(nvml.keys() == smi.keys())
    _require(all(abs(d["TotalBytes"] - smi[uid]["TotalMiB"] * MIB) <= MIB for uid, d in nvml.items()))
    devices = list(nvml.values())
    ecc = [d["VolatileUncorrectedECC"] for d in devices if d["VolatileUncorrectedECC"] is not None]
    summary = {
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
    return summary, pods, (r1, r2)


def summarize_ccp_gpu_capture(path: str | Path, *, sha256: str, producer_sha: str,
                              node: str, node_uid: str, namespace: str, as_of: str) -> dict:
    """Display only the aggregate, never individual Pod or device references."""
    return _load_ccp_gpu_capture(path, sha256=sha256, producer_sha=producer_sha,
                                node=node, node_uid=node_uid, namespace=namespace, as_of=as_of)[0]


def _no_aliases(value, fields):
    _require(type(value) is dict)
    canonical = {field.casefold(): field for field in fields.split()}
    _require(all(key.casefold() not in canonical or key == canonical[key.casefold()]
                 for key in value))


def _slice_read_window(report, slices, summary, start, finish):
    """Only a reported read whose exact response is pinned can support a join."""
    _no_aliases(report, "target collection_started_at observed_at read_timeline endpoint_slice_list_resource_version")
    _no_aliases(report["target"], "namespace name uid")
    _no_aliases(slices, "metadata items")
    _no_aliases(slices.get("metadata", {}), "resourceVersion continue remainingItemCount")
    timeline = report.get("read_timeline")
    if type(timeline) is not list or len(timeline) != 3:
        return None
    fields = ("service_before", "endpoint_slices", "service_after")
    names = ("service_get_before", "endpoint_slice_list", "service_get_after")
    previous = start
    windows = []
    for read, field, name in zip(timeline, fields, names):
        _no_aliases(read, "name started_at completed_at response_sha256 response_resource_version request_consistency request_label_selector")
        if (read.get("name") != name
                or read.get("response_sha256") != summary["source_sha256"][field]):
            return None
        a, b = _timestamp(read.get("started_at")), _timestamp(read.get("completed_at"))
        if not previous <= a <= b <= finish:
            return None
        windows.append((a, b))
        previous = b
    version = slices.get("metadata", {}).get("resourceVersion")
    if (not isinstance(version, str) or not version
            or timeline[1].get("response_resource_version") != version
            or report.get("endpoint_slice_list_resource_version") != version
            or timeline[1].get("request_consistency") != "MOST_RECENT"
            or timeline[1].get("request_label_selector") !=
               "kubernetes.io/service-name=" + summary["target"]["name"]):
        return None
    return windows[1]


def _reported_reference_chain(report, slices, summary, pods, reference_window, *, node, namespace, start, finish):
    """Count reported identity intersections, not physical allocation or health."""
    window = _slice_read_window(report, slices, summary, start, finish)
    overlap = (None if window is None else
               max(window[0], reference_window[0]) <= min(window[1], reference_window[1]))
    matched = set()
    if overlap:
        uids = {p["uid"]: name for name, p in pods.items()}
        for item in slices["items"]:
            _no_aliases(item, "metadata endpoints")
            meta = item["metadata"]
            _no_aliases(meta, "namespace name uid labels ownerReferences")
            owners = meta.get("ownerReferences") or []
            for owner in owners:
                _no_aliases(owner, "kind apiVersion name uid controller")
            if (meta["labels"].get("endpointslice.kubernetes.io/managed-by") != "endpointslice-controller.k8s.io"
                    or not any(owner.get("kind") == "Service" and owner.get("controller") is True
                               for owner in owners)):
                continue
            # _load_endpoint_capture already requires this Service owner UID,
            # API version, name and namespace to agree with the archived target.
            for endpoint in _rows(item.get("endpoints"), MAX_REFERENCES):
                _no_aliases(endpoint, "targetRef nodeName")
                ref = endpoint.get("targetRef")
                if ref is None:
                    continue
                _no_aliases(ref, "apiVersion kind namespace name uid")
                # Kubernetes' EndpointSlice controller omits the optional
                # ObjectReference.apiVersion for Pods. A present value must
                # still be exactly core/v1; no other identity gate is relaxed.
                if ref.get("kind") != "Pod" or ("apiVersion" in ref and ref["apiVersion"] != "v1"):
                    continue
                name, uid, ns = (ref.get(k) for k in ("name", "uid", "namespace"))
                for value in (name, uid, ns, endpoint.get("nodeName")):
                    if value is not None:
                        _identifier(value)
                if not all((name, uid, ns)):
                    continue
                if name in pods or uid in uids:
                    _require(ns == namespace and name in pods and pods[name]["uid"] == uid)
                    if endpoint.get("nodeName") is not None:
                        _require(endpoint["nodeName"] == node)
                        matched.add(name)
    status = ("ENDPOINT_SLICE_READ_UNBOUND" if overlap is None else
              "REFERENCE_WINDOWS_NOT_OVERLAPPING" if not overlap else
              "REPORTED_POD_REFERENCE_MATCH" if matched else "NO_REPORTED_MATCH")
    return {
        "status": status,
        "reported_reference_windows_overlap": overlap,
        "matched_pod_count": len(matched),
        "matched_plugin_reference_count": sum(pods[name]["plugin"] for name in matched),
        "matched_claim_reference_count": sum(pods[name]["claim"] for name in matched),
        "node_uid_independently_verified": False,
        "physical_gpu_mapping_verified": False,
        "complete_occupancy_known": False,
    }


def build_ccp_gpu_context(endpoint_path: str | Path, path: str | Path, *,
                          endpoint_sha256: str, sha256: str, producer_sha: str,
                          node: str, node_uid: str, namespace: str, as_of: str) -> tuple[dict, dict]:
    """Co-display pinned archives and compare reported Pod references only.

    Both files are read once; neither archive is authenticated. The Endpoint
    classification remains a reported claim, not native Oracle replay.
    """
    endpoint_summary, report, slices = _load_endpoint_capture(endpoint_path)
    _require(type(endpoint_sha256) is str
             and re.fullmatch(r"[0-9a-f]{64}", endpoint_sha256) is not None)
    _require(endpoint_summary["capture_sha256"] == endpoint_sha256)
    _require(endpoint_summary["target"]["namespace"] == namespace)
    clock = _timestamp(as_of)
    start = _timestamp(endpoint_summary["reported_collection_started_at"])
    finish = _timestamp(endpoint_summary["reported_observed_at"])
    _require(start <= finish <= clock and clock - start <= 300 * NANO)
    gpu, pods, reference_window = _load_ccp_gpu_capture(path, sha256=sha256, producer_sha=producer_sha,
                                                       node=node, node_uid=node_uid, namespace=namespace,
                                                       as_of=as_of)
    gpu_start = _timestamp(gpu["reported_capture_started_at"])
    gpu_finish = _timestamp(gpu["reported_capture_finished_at"])
    _require(max(start, gpu_start) <= min(finish, gpu_finish))
    context = {
        "schema_version": "sre.ccp-gpu-incident-context/v1",
        "endpoint_capture_sha256": endpoint_sha256,
        "gpu_observation": gpu,
        "association": "REPORTED_NAMESPACE_AND_TIME_WINDOW_ONLY",
        "reported_namespace_matches": True,
        "reported_time_windows_overlap": True,
        "reported_reference_chain": _reported_reference_chain(
            report, slices, endpoint_summary, pods, reference_window,
            node=node, namespace=namespace, start=start, finish=finish),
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
    return endpoint_summary, context
