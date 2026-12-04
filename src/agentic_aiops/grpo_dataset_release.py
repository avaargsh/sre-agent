"""Three-way GRPO dataset release gate with a deterministic, replayable receipt.

The gate verifies split-specific provenance and cross-split structural isolation.
It does not authenticate approval issuers, prove live faults, or authorize training.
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

from .grpo_dataset_audit import audit_dataset_splits
from .grpo_dataset_provenance import verify_dataset_provenance

_SPLITS = ("train", "validation", "test")
_ARTIFACTS = ("dataset", "receipts", "manifest")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_MAX_FILE_BYTES = 4 * 1024 * 1024


def _read_regular(path: str | Path, *, name: str) -> bytes:
    source = Path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise ValueError(f"{name} must be a readable regular non-symlink file") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(f"{name} must be a regular non-symlink file")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(_MAX_FILE_BYTES + 1)
    finally:
        os.close(descriptor)
    if not raw or len(raw) > _MAX_FILE_BYTES:
        raise ValueError(f"empty or oversized {name}")
    return raw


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
    seen_inodes: set[tuple[int, int]] = set()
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
            path = Path(artifacts[artifact])
            if path.is_symlink():
                raise ValueError(f"{split} {artifact} must not be a symlink")
            resolved = path.resolve(strict=True)
            if resolved in seen_paths:
                raise ValueError("all nine dataset, receipt and manifest paths must be distinct")
            seen_paths.add(resolved)
            metadata = resolved.stat()
            inode = (metadata.st_dev, metadata.st_ino)
            if inode in seen_inodes:
                raise ValueError("hard-linked dataset release inputs are not allowed")
            seen_inodes.add(inode)
            normalized[split][artifact] = path
    return normalized


def _render_release(
    datasets: Mapping[str, Mapping[str, str | Path]],
    expected_sha256: Mapping[str, Mapping[str, str]],
) -> tuple[bytes, dict[str, Any]]:
    normalized = _validate_bundle(datasets, expected_sha256)
    verified: dict[str, dict[str, Any]] = {}
    for split in _SPLITS:
        artifacts = normalized[split]
        pins = expected_sha256[split]
        verified[split] = verify_dataset_provenance(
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

    separation = audit_dataset_splits(
        normalized["train"]["dataset"],
        normalized["validation"]["dataset"],
        normalized["test"]["dataset"],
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
    """Verify all split manifests and publish one create-only release receipt."""
    normalized = _validate_bundle(datasets, expected_sha256)
    output_path = Path(output)
    if output_path.is_symlink():
        raise ValueError("release receipt output must not be a symlink")
    output_resolved = output_path.resolve()
    if output_resolved in {
        path.resolve() for artifacts in normalized.values() for path in artifacts.values()
    }:
        raise ValueError("release receipt output must be distinct from all inputs")
    encoded, summary = _render_release(normalized, expected_sha256)
    _publish_create_only(output_path, encoded)
    return summary


def verify_dataset_release(
    release_receipt_file: str | Path,
    datasets: Mapping[str, Mapping[str, str | Path]],
    expected_sha256: Mapping[str, Mapping[str, str]],
    *,
    expected_release_receipt_sha256: str,
) -> dict[str, Any]:
    """Rebuild and byte-compare a release receipt without writing any files."""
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
    receipt_inode = receipt_resolved.stat()
    if (receipt_inode.st_dev, receipt_inode.st_ino) in {
        (path.stat().st_dev, path.stat().st_ino)
        for artifacts in normalized.values() for path in artifacts.values()
    }:
        raise ValueError("release receipt must not be hard-linked to a dataset input")

    receipt_raw = _read_regular(receipt_path, name="release receipt")
    receipt_sha = hashlib.sha256(receipt_raw).hexdigest()
    if receipt_sha != expected_release_receipt_sha256:
        raise ValueError("release receipt SHA-256 mismatch")

    expected_raw, summary = _render_release(normalized, expected_sha256)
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
