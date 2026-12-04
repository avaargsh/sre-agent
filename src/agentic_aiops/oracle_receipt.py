"""Package a controlled CrashLoop Oracle receipt as untrusted GRPO source data.

This adapter preserves receipt/source hashes but does not authenticate the
receipt, infer or approve an Oracle label, or establish a live production fault.
A separate data owner must create and pin the GRPO import approval manifest.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

_MAX_RECEIPT_BYTES = 256 * 1024
_MAX_SCENARIO_BYTES = 512 * 1024
# Match the downstream GRPO import contract; event UIDs retain their own bound.
_MAX_OBSERVATION_CHARS = 4096
_CASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_GIT_SHA = re.compile(r"[0-9a-f]{40}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_TARGET = {"Namespace": "sre-crashloop-lab", "Name": "recoverable-crash"}
_PHASES = ("before", "during", "after")
_SOURCE_FILES = frozenset({
    "admin-before.json", "observer.json", "probe.txt", "admin-after.json",
    "events.json", "report.json",
})
_RECEIPT_FIELDS = {
    "schema_version", "git_sha", "target", "observations", "verdict",
    "native_reports_replayed", "source_authenticated",
    "live_execution_authenticated", "production_eligible", "execution_authorized",
}
_OBSERVATION_FIELDS = {
    "resource_version", "spec_sha256", "app_restart_count", "app_container_id",
    "witness_container_id", "backoff_event_uids", "sha256",
}


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _constant(value: str) -> None:
    raise ValueError(f"non-finite JSON value: {value}")


def _read_receipt(path: str | Path) -> tuple[bytes, dict[str, Any]]:
    source = Path(path)
    flags = (os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        fd = os.open(source, flags)
    except OSError as exc:
        raise ValueError("receipt must be a readable regular non-symlink file") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("receipt must be a regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(_MAX_RECEIPT_BYTES + 1)
    finally:
        os.close(fd)
    if not raw or len(raw) > _MAX_RECEIPT_BYTES:
        raise ValueError("empty or oversized Oracle receipt")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                           parse_constant=_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("invalid Oracle receipt JSON") from exc
    if type(value) is not dict:
        raise ValueError("Oracle receipt must be an object")
    return raw, value


def _exact(value: Any, keys: set[str], name: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != keys:
        raise ValueError(f"{name} fields must be exactly {sorted(keys)}")
    return value


def _text(value: Any, name: str, limit: int = 512) -> str:
    if type(value) is not str or not value.strip() or len(value) > limit:
        raise ValueError(f"invalid {name}")
    value.encode("utf-8", errors="strict")
    return value


def _validate_receipt(value: dict[str, Any]) -> dict[str, Any]:
    receipt = _exact(value, _RECEIPT_FIELDS, "receipt")
    if receipt["schema_version"] != "sre.crashloop-lab/v1":
        raise ValueError("unsupported Oracle receipt schema")
    if type(receipt["git_sha"]) is not str or not _GIT_SHA.fullmatch(receipt["git_sha"]):
        raise ValueError("invalid receipt git_sha")
    target = _exact(receipt["target"], {"Namespace", "Name", "UID"}, "target")
    if target["Namespace"] != _TARGET["Namespace"] or target["Name"] != _TARGET["Name"]:
        raise ValueError("receipt target does not match controlled CrashLoop lab")
    _text(target["UID"], "target UID", 128)
    if receipt["verdict"] != "MATCHED_CONTROLLED_CRASHLOOP_RECOVERY":
        raise ValueError("receipt verdict mismatch")
    expected_flags = {
        "native_reports_replayed": True,
        "source_authenticated": False,
        "live_execution_authenticated": False,
        "production_eligible": False,
        "execution_authorized": False,
    }
    for key, expected in expected_flags.items():
        if type(receipt[key]) is not bool or receipt[key] is not expected:
            raise ValueError(f"unexpected Oracle receipt attestation: {key}")

    observations = _exact(receipt["observations"], set(_PHASES), "observations")
    normalized: dict[str, dict[str, Any]] = {}
    for phase in _PHASES:
        item = _exact(observations[phase], _OBSERVATION_FIELDS, f"{phase} observation")
        _text(item["resource_version"], f"{phase} resource_version", 256)
        if type(item["spec_sha256"]) is not str or not _SHA256.fullmatch(item["spec_sha256"]):
            raise ValueError(f"invalid {phase} spec_sha256")
        if type(item["app_restart_count"]) is not int or item["app_restart_count"] < 0:
            raise ValueError(f"invalid {phase} app_restart_count")
        if type(item["app_container_id"]) is not str:
            raise ValueError(f"invalid {phase} app_container_id")
        if item["app_container_id"]:
            _text(item["app_container_id"], f"{phase} app_container_id", 512)
        _text(item["witness_container_id"], f"{phase} witness_container_id", 512)
        events = item["backoff_event_uids"]
        if type(events) is not list or len(events) > 128 or any(
            type(event) is not str or not _ID.fullmatch(event) for event in events
        ) or len(set(events)) != len(events):
            raise ValueError(f"invalid {phase} BackOff event UID list")
        source_hashes = _exact(item["sha256"], set(_SOURCE_FILES), f"{phase} source sha256")
        if any(type(digest) is not str or not _SHA256.fullmatch(digest)
               for digest in source_hashes.values()):
            raise ValueError(f"invalid {phase} source sha256")
        normalized[phase] = item

    before, during, after = (normalized[phase] for phase in _PHASES)
    if before["app_restart_count"] != 0 or not before["app_container_id"] or before["backoff_event_uids"]:
        raise ValueError("invalid healthy before phase")
    if during["app_restart_count"] <= 0 or not during["backoff_event_uids"]:
        raise ValueError("during phase must contain restart and kubelet BackOff evidence")
    if after["app_restart_count"] < during["app_restart_count"] or not after["app_container_id"]:
        raise ValueError("invalid after phase restart progression")
    if before["app_container_id"] == after["app_container_id"]:
        raise ValueError("after phase must identify the recovered app container")
    if len({item["resource_version"] for item in normalized.values()}) != 3:
        raise ValueError("resourceVersion must change across all three phases")
    if len({item["witness_container_id"] for item in normalized.values()}) != 1:
        raise ValueError("witness container identity changed across phases")
    if len({item["spec_sha256"] for item in normalized.values()}) != 1:
        raise ValueError("Pod spec changed across phases")
    return {"target": target, "observations": normalized}


def _publish_create_only(output: str | Path, raw: bytes) -> None:
    destination = Path(output)
    if not destination.parent.is_dir():
        raise ValueError("output parent directory must already exist")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"scenario output already exists: {destination}")
    stage: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", prefix=".sre-scenario-stage-", dir=destination.parent,
            delete=False,
        ) as stream:
            stage = Path(stream.name)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(stage, destination)
        directory_fd = os.open(destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if stage is not None:
            stage.unlink(missing_ok=True)


def package_crashloop_receipt(
    receipt_file: str | Path, *, case_id: str, output: str | Path,
) -> dict[str, Any]:
    """Create an unreviewed source scenario; never emit an Oracle approval.

    The receipt's own flags are required to remain explicitly untrusted.
    A separate reviewer must author and out-of-band pin import approval.
    """
    if type(case_id) is not str or not _CASE_ID.fullmatch(case_id):
        raise ValueError("invalid case_id")
    raw, parsed = _read_receipt(receipt_file)
    checked = _validate_receipt(parsed)
    receipt_sha = hashlib.sha256(raw).hexdigest()
    observations = []
    for phase in _PHASES:
        item = checked["observations"][phase]
        frozen = {
            "phase": phase,
            "resource_version": item["resource_version"],
            "app_restart_count": item["app_restart_count"],
            "app_container_id": item["app_container_id"],
            "witness_container_id": item["witness_container_id"],
            "backoff_event_uids": item["backoff_event_uids"],
            "spec_sha256": item["spec_sha256"],
            "source_file_sha256": item["sha256"],
        }
        observation = json.dumps(frozen, sort_keys=True, separators=(",", ":"))
        if len(observation) > _MAX_OBSERVATION_CHARS:
            raise ValueError(f"{phase} observation exceeds GRPO import character limit")
        observations.append({
            "evidence_id": f"ev-{phase}",
            "source": "kubernetes",
            "observation": observation,
        })

    scenario = {
        "case_id": case_id,
        "bundle": {
            "incident": {
                "summary": (
                    "Kubernetes Pod restart alert for "
                    f"{checked['target']['Namespace']}/{checked['target']['Name']}; "
                    "compare the before, during and after read-only observations."
                ),
            },
            "evidence": observations,
            "hypotheses": [],
            "entities": [],
            "edges": [],
            "changes": [],
            "metadata": {
                "source": "oracle-lab-unverified",
                "receipt_schema": "sre.crashloop-lab/v1",
                "receipt_sha256": receipt_sha,
                "git_sha": parsed["git_sha"],
                "target": checked["target"],
                "phase_source_sha256": {
                    phase: checked["observations"][phase]["sha256"] for phase in _PHASES
                },
                "source_authenticated": False,
                "live_execution_authenticated": False,
            },
        },
        "outcome": {"status": "UNREVIEWED", "requires_independent_approval": True},
    }
    encoded = (json.dumps(scenario, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False) + "\n").encode("utf-8")
    if len(encoded) > _MAX_SCENARIO_BYTES:
        raise ValueError("generated source scenario exceeds byte limit")
    _publish_create_only(output, encoded)
    return {
        "schema_version": "sre.grpo.oracle-source-package/v1",
        "case_id": case_id,
        "source_receipt_sha256": receipt_sha,
        "scenario_sha256": hashlib.sha256(encoded).hexdigest(),
        "source_classification": "oracle-lab-unverified",
        "independent_approval_required": True,
        "oracle_label_generated": False,
        "training_admission_authorized": False,
        "production_eligible": False,
    }
