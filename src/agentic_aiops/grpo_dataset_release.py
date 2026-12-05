"""Three-way GRPO dataset release gate with a deterministic, replayable receipt.

All nine source artifacts are opened once and validated from immutable byte
snapshots. The gate does not authenticate approval issuers, prove live faults,
or authorize model training.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any, Mapping

from .grpo_dataset_audit import audit_dataset_splits_bytes
from .grpo_dataset_provenance import verify_dataset_provenance_bytes

_SPLITS = ("train", "validation", "test")
_ARTIFACTS = ("dataset", "receipts", "manifest")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_MAX_FILE_BYTES = 4 * 1024 * 1024


def _read_regular_snapshot(
    path: str | Path, *, name: str
) -> tuple[bytes, tuple[int, int]]:
    """Open one regular inode, read bounded bytes once, and detect path swaps."""
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise ValueError("secure no-follow snapshot reads unavailable")
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            | getattr(os, "O_CLOEXEC", 0),
        )
    except OSError as exc:
        raise ValueError(f"{name} must be a readable regular non-symlink file") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= _MAX_FILE_BYTES:
            raise ValueError(f"{name} must be a bounded regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(_MAX_FILE_BYTES + 1)
        after = os.fstat(descriptor)
        identity_before = (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, before.st_ctime_ns,
        )
        identity_after = (
            after.st_dev, after.st_ino, after.st_size,
            after.st_mtime_ns, after.st_ctime_ns,
        )
        if identity_before != identity_after:
            raise ValueError(f"{name} changed while being read")
    finally:
        os.close(descriptor)

    if not raw or len(raw) > _MAX_FILE_BYTES or len(raw) != before.st_size:
        raise ValueError(f"empty or oversized {name}")
    try:
        current = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise ValueError(f"{name} path changed while being read") from exc
    if (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino):
        raise ValueError(f"{name} path changed while being read")
    return raw, (before.st_dev, before.st_ino)


def _validate_bundle(
    datasets: Mapping[str, Mapping[str, str | Path]],
    expected_sha256: Mapping[str, Mapping[str, str]],
) -> dict[str, dict[str, Path]]:
    if not isinstance(datasets, Mapping) or set(datasets) != set(_SPLITS):
        raise ValueError("datasets must contain exactly train, validation and test")
    if not isinstance(expected_sha256, Mapping) or set(expected_sha256) != set(_SPLITS):
        raise ValueError("expected_sha256 must contain exactly train, validation and test")

    normalized: dict[str, dict[str, Path]] = {}
    seen_paths: set[Path] = set()
    for split in _SPLITS:
        artifacts = datasets[split]
        pins = expected_sha256[split]
        if not isinstance(artifacts, Mapping) or set(artifacts) != set(_ARTIFACTS):
            raise ValueError(f"{split} artifacts must contain dataset, receipts and manifest")
        if not isinstance(pins, Mapping) or set(pins) != set(_ARTIFACTS):
            raise ValueError(f"{split} pins must contain dataset, receipts and manifest")
        normalized[split] = {}
        for artifact in _ARTIFACTS:
            pin = pins[artifact]
            if type(pin) is not str or not _SHA256.fullmatch(pin):
                raise ValueError(f"invalid {split} {artifact} SHA-256 pin")
            try:
                path = Path(artifacts[artifact])
                path_key = Path(os.path.abspath(path))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"invalid {split} {artifact} path") from exc
            if path_key in seen_paths:
                raise ValueError("all nine release input paths must be distinct")
            seen_paths.add(path_key)
            normalized[split][artifact] = path
    return normalized


def _snapshot_bundle(
    normalized: Mapping[str, Mapping[str, Path]],
) -> tuple[dict[str, dict[str, bytes]], set[tuple[int, int]]]:
    snapshots: dict[str, dict[str, bytes]] = {}
    seen_inodes: set[tuple[int, int]] = set()
    for split in _SPLITS:
        snapshots[split] = {}
        for artifact in _ARTIFACTS:
            raw, inode = _read_regular_snapshot(
                normalized[split][artifact], name=f"{split} {artifact}"
            )
            if inode in seen_inodes:
                raise ValueError("all nine release inputs must be distinct regular files")
            seen_inodes.add(inode)
            snapshots[split][artifact] = raw
    return snapshots, seen_inodes


def _render_release_from_snapshots(
    snapshots: Mapping[str, Mapping[str, bytes]],
    expected_sha256: Mapping[str, Mapping[str, str]],
) -> tuple[bytes, dict[str, Any]]:
    verified: dict[str, dict[str, Any]] = {}
    for split in _SPLITS:
        artifacts = snapshots[split]
        pins = expected_sha256[split]
        verified[split] = verify_dataset_provenance_bytes(
            artifacts["manifest"],
            artifacts["dataset"],
            artifacts["receipts"],
            expected_manifest_sha256=pins["manifest"],
            expected_dataset_sha256=pins["dataset"],
            expected_receipts_sha256=pins["receipts"],
            expected_split=split,
        )
        if verified[split]["status"] != "CONTENT_MATCH":
            raise ValueError(f"{split} provenance did not verify")

    separation = audit_dataset_splits_bytes(
        snapshots["train"]["dataset"],
        snapshots["validation"]["dataset"],
        snapshots["test"]["dataset"],
        expected_train_sha256=expected_sha256["train"]["dataset"],
        expected_validation_sha256=expected_sha256["validation"]["dataset"],
        expected_test_sha256=expected_sha256["test"]["dataset"],
    )
    if separation["status"] != "THREE_WAY_STRUCTURALLY_SEPARATED":
        raise ValueError("three-way dataset separation did not verify")

    datasets_receipt = {
        split: {
            "dataset_sha256": verified[split]["dataset_sha256"],
            "receipt_ledger_sha256": verified[split]["receipt_ledger_sha256"],
            "provenance_manifest_sha256": verified[split]["manifest_sha256"],
            "episode_count": verified[split]["episode_count"],
            "split": split,
            "provenance_status": verified[split]["status"],
        }
        for split in _SPLITS
    }
    train_count = verified["train"]["episode_count"]
    receipt = {
        "schema_version": "sre.grpo.dataset-release-receipt/v1",
        "status": "STRUCTURAL_ACCEPTANCE_PENDING_INDEPENDENT_APPROVAL",
        "datasets": datasets_receipt,
        "cross_split_audit": separation,
        "approval": {
            "status": "IMPORT_APPROVAL_DIGESTS_BOUND",
            "train_episode_count": train_count,
            "approval_sha256_bound_count": train_count,
            "issuer_identity_authenticated": False,
            "approval_artifacts_reopened_at_release": False,
            "independent_release_approval_required": True,
        },
        "source_authenticated": False,
        "live_fault_injection_verified": False,
        "semantic_near_duplicate_detection": False,
        "training_admission_authorized": False,
        "production_eligible": False,
    }
    encoded = (
        json.dumps(
            receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ) + "\n"
    ).encode("utf-8")
    summary = {
        "schema_version": "sre.grpo.dataset-release-summary/v1",
        "status": receipt["status"],
        "release_receipt_sha256": hashlib.sha256(encoded).hexdigest(),
        "episode_counts": {
            split: verified[split]["episode_count"] for split in _SPLITS
        },
        "training_admission_authorized": False,
        "production_eligible": False,
    }
    return encoded, summary


def _publish_create_only(output: str | Path, raw: bytes) -> None:
    destination = Path(output)
    if not destination.parent.is_dir():
        raise ValueError("release receipt output parent directory must already exist")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"release receipt output already exists: {destination}")
    stage: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", prefix=".sre-release-stage-",
            dir=destination.parent, delete=False,
        ) as stream:
            stage = Path(stream.name)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(stage, destination)
        directory_fd = os.open(
            destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if stage is not None:
            stage.unlink(missing_ok=True)


def build_dataset_release(
    datasets: Mapping[str, Mapping[str, str | Path]],
    expected_sha256: Mapping[str, Mapping[str, str]],
    *,
    output: str | Path,
) -> dict[str, Any]:
    """Verify one snapshot of all nine inputs and publish a create-only receipt."""
    normalized = _validate_bundle(datasets, expected_sha256)
    output_path = Path(output)
    if output_path.is_symlink():
        raise ValueError("release receipt output must not be a symlink")
    output_resolved = output_path.resolve()
    input_resolved = {
        path.resolve(strict=True)
        for artifacts in normalized.values() for path in artifacts.values()
    }
    if output_resolved in input_resolved:
        raise ValueError("release receipt output must be distinct from all inputs")

    snapshots, _ = _snapshot_bundle(normalized)
    encoded, summary = _render_release_from_snapshots(snapshots, expected_sha256)
    _publish_create_only(output_path, encoded)
    return summary


def verify_dataset_release(
    release_receipt_file: str | Path,
    datasets: Mapping[str, Mapping[str, str | Path]],
    expected_sha256: Mapping[str, Mapping[str, str]],
    *,
    expected_release_receipt_sha256: str,
) -> dict[str, Any]:
    """Rebuild and byte-compare from one read of each source file, without writes."""
    if (
        type(expected_release_receipt_sha256) is not str
        or not _SHA256.fullmatch(expected_release_receipt_sha256)
    ):
        raise ValueError("invalid release receipt SHA-256 pin")
    normalized = _validate_bundle(datasets, expected_sha256)
    receipt_path = Path(release_receipt_file)
    if receipt_path.is_symlink():
        raise ValueError("release receipt must not be a symlink")
    receipt_resolved = receipt_path.resolve(strict=True)
    input_resolved = {
        path.resolve(strict=True)
        for artifacts in normalized.values() for path in artifacts.values()
    }
    if receipt_resolved in input_resolved:
        raise ValueError("release receipt must be distinct from all dataset inputs")

    receipt_raw, receipt_inode = _read_regular_snapshot(
        receipt_path, name="release receipt"
    )
    snapshots, input_inodes = _snapshot_bundle(normalized)
    if receipt_inode in input_inodes:
        raise ValueError("release receipt must not be hard-linked to a dataset input")
    receipt_sha = hashlib.sha256(receipt_raw).hexdigest()
    if receipt_sha != expected_release_receipt_sha256:
        raise ValueError("release receipt SHA-256 mismatch")

    expected_raw, summary = _render_release_from_snapshots(snapshots, expected_sha256)
    if receipt_raw != expected_raw:
        raise ValueError("release receipt content mismatch")
    return {
        "schema_version": "sre.grpo.dataset-release-verification/v1",
        "status": "CONTENT_MATCH",
        "release_receipt_sha256": receipt_sha,
        "episode_counts": summary["episode_counts"],
        "training_admission_authorized": False,
        "production_eligible": False,
    }
