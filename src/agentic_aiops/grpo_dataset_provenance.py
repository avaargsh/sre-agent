"""Build a digest-bound provenance manifest for an assembled SRE GRPO dataset."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

from .grpo_training import load_episodes_bytes

SCHEMA = "sre.grpo.dataset-provenance/v1"
RECEIPT_SCHEMA = "sre.grpo.import-receipt/v1"
_SPLITS = frozenset({"train", "validation", "test"})
_CLASSIFICATIONS = frozenset({"unclassified", "synthetic-regression", "oracle-lab-unverified"})
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_LINE_BYTES = 32 * 1024
_RECEIPT_FIELDS = {
    "schema_version", "case_id", "episode_id", "source_sha256",
    "approval_sha256", "episode_sha256", "source_classification",
    "independent_issuer_verified", "live_fault_injection_verified",
}


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON value: {value}")


def _read_regular(path: str | Path, *, name: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(Path(path), flags)
    except OSError as exc:
        raise ValueError(f"{name} must be a readable regular non-symlink file") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{name} must be a regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(_MAX_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if not raw or len(raw) > _MAX_FILE_BYTES:
        raise ValueError(f"empty or oversized {name}")
    return raw


def _jsonl_lines(raw: bytes, *, name: str) -> list[bytes]:
    if not raw.endswith(b"\n"):
        raise ValueError(f"{name} must end with LF")
    records = raw.split(b"\n")[:-1]
    if not records or any(not record.strip() for record in records):
        raise ValueError(f"{name} contains an empty or blank JSONL record")
    if any(len(record) > _MAX_LINE_BYTES for record in records):
        raise ValueError(f"{name} contains an oversized JSONL record")
    return [record + b"\n" for record in records]


def _parse_receipt(line: bytes) -> dict[str, Any]:
    try:
        value = json.loads(line[:-1].decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("invalid import receipt JSON") from exc
    if type(value) is not dict or set(value) != _RECEIPT_FIELDS:
        raise ValueError(f"import receipt fields must be exactly {sorted(_RECEIPT_FIELDS)}")
    if value["schema_version"] != RECEIPT_SCHEMA:
        raise ValueError("unsupported import receipt schema")
    for field in ("case_id", "episode_id"):
        if type(value[field]) is not str or not _ID.fullmatch(value[field]):
            raise ValueError(f"invalid import receipt {field}")
    for field in ("source_sha256", "approval_sha256", "episode_sha256"):
        if type(value[field]) is not str or not _SHA256.fullmatch(value[field]):
            raise ValueError(f"invalid import receipt {field}")
    if type(value["source_classification"]) is not str or value["source_classification"] not in _CLASSIFICATIONS:
        raise ValueError("unsupported source_classification")
    for field in ("independent_issuer_verified", "live_fault_injection_verified"):
        if type(value[field]) is not bool or value[field] is not False:
            raise ValueError(f"import receipt attestation must remain false: {field}")
    return value


def _publish_create_only(output: str | Path, raw: bytes) -> None:
    destination = Path(output)
    if not destination.parent.is_dir():
        raise ValueError("output parent directory must already exist")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"provenance output already exists: {destination}")
    stage: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", prefix=".sre-provenance-stage-", dir=destination.parent, delete=False) as stream:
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


def _validate_provenance_pins(
    *,
    expected_dataset_sha256: str,
    expected_receipts_sha256: str,
    expected_split: str,
) -> None:
    if type(expected_split) is not str or expected_split not in _SPLITS:
        raise ValueError("expected_split must be train, validation or test")
    for name, pin in (
        ("dataset SHA-256", expected_dataset_sha256),
        ("receipt ledger SHA-256", expected_receipts_sha256),
    ):
        if type(pin) is not str or not _SHA256.fullmatch(pin):
            raise ValueError(f"invalid {name} pin")


def _render_dataset_provenance_bytes(
    dataset_raw: bytes,
    receipts_raw: bytes,
    *,
    expected_dataset_sha256: str,
    expected_receipts_sha256: str,
    expected_split: str,
) -> tuple[bytes, dict[str, Any]]:
    """Render canonical provenance from the exact byte snapshots supplied."""
    _validate_provenance_pins(
        expected_dataset_sha256=expected_dataset_sha256,
        expected_receipts_sha256=expected_receipts_sha256,
        expected_split=expected_split,
    )
    if type(dataset_raw) is not bytes or not 0 < len(dataset_raw) <= _MAX_FILE_BYTES:
        raise ValueError("empty or oversized episode dataset")
    if type(receipts_raw) is not bytes or not 0 < len(receipts_raw) <= _MAX_FILE_BYTES:
        raise ValueError("empty or oversized import receipt ledger")
    dataset_sha = hashlib.sha256(dataset_raw).hexdigest()
    receipts_sha = hashlib.sha256(receipts_raw).hexdigest()
    if dataset_sha != expected_dataset_sha256:
        raise ValueError("episode dataset SHA-256 mismatch")
    if receipts_sha != expected_receipts_sha256:
        raise ValueError("receipt ledger SHA-256 mismatch")

    dataset_lines = _jsonl_lines(dataset_raw, name="episode dataset")
    receipt_lines = _jsonl_lines(receipts_raw, name="import receipt ledger")
    episodes = load_episodes_bytes(dataset_raw)
    if len(episodes) != len(dataset_lines):
        raise ValueError("Episode parser and dataset line inventory disagree")
    if len(receipt_lines) != len(episodes):
        raise ValueError("import receipt count must exactly match Episode count")

    receipts_by_episode: dict[str, tuple[dict[str, Any], bytes]] = {}
    case_ids: set[str] = set()
    for line in receipt_lines:
        receipt = _parse_receipt(line)
        episode_id = receipt["episode_id"]
        if episode_id in receipts_by_episode:
            raise ValueError(f"duplicate import receipt episode_id: {episode_id}")
        if receipt["case_id"] in case_ids:
            raise ValueError(f"duplicate import receipt case_id: {receipt['case_id']}")
        case_ids.add(receipt["case_id"])
        receipts_by_episode[episode_id] = (receipt, line)

    entries: list[dict[str, Any]] = []
    matched_ids: set[str] = set()
    for index, (episode, line) in enumerate(zip(episodes, dataset_lines, strict=True), start=1):
        if episode.split != expected_split:
            raise ValueError(f"dataset may contain only {expected_split} Episodes")
        matched = receipts_by_episode.get(episode.episode_id)
        if matched is None:
            raise ValueError(f"missing import receipt for Episode: {episode.episode_id}")
        receipt, receipt_line = matched
        if receipt["episode_sha256"] != hashlib.sha256(line).hexdigest():
            raise ValueError(f"episode_sha256 mismatch for Episode: {episode.episode_id}")
        matched_ids.add(episode.episode_id)
        entries.append({
            "line_number": index,
            "case_id": receipt["case_id"],
            "episode_id": episode.episode_id,
            "fault_family": episode.fault_family,
            "split": episode.split,
            "source_classification": receipt["source_classification"],
            "source_sha256": receipt["source_sha256"],
            "approval_sha256": receipt["approval_sha256"],
            "episode_sha256": receipt["episode_sha256"],
            "import_receipt_sha256": hashlib.sha256(receipt_line).hexdigest(),
            "independent_issuer_verified": False,
            "live_fault_injection_verified": False,
        })
    if matched_ids != set(receipts_by_episode):
        raise ValueError("receipt ledger contains an Episode absent from dataset")

    manifest = {
        "schema_version": SCHEMA,
        "dataset_sha256": dataset_sha,
        "receipt_ledger_sha256": receipts_sha,
        "split": expected_split,
        "episode_count": len(episodes),
        "episodes": entries,
        "source_authenticated": False,
        "independent_issuer_verified": False,
        "live_fault_injection_verified": False,
        "training_admission_authorized": False,
        "production_eligible": False,
        "semantic_near_duplicate_detection": False,
    }
    encoded = (
        json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")
    return encoded, {
        "schema_version": "sre.grpo.dataset-provenance-receipt/v1",
        "dataset_sha256": dataset_sha,
        "receipt_ledger_sha256": receipts_sha,
        "manifest_sha256": hashlib.sha256(encoded).hexdigest(),
        "split": expected_split,
        "episode_count": len(episodes),
        "source_authenticated": False,
        "training_admission_authorized": False,
        "production_eligible": False,
    }


def _render_dataset_provenance(
    dataset_file: str | Path,
    receipts_file: str | Path,
    *,
    expected_dataset_sha256: str,
    expected_receipts_sha256: str,
    expected_split: str,
) -> tuple[bytes, dict[str, Any]]:
    """Read each input once, then render from immutable in-memory snapshots."""
    dataset_raw = _read_regular(dataset_file, name="episode dataset")
    receipts_raw = _read_regular(receipts_file, name="import receipt ledger")
    return _render_dataset_provenance_bytes(
        dataset_raw, receipts_raw,
        expected_dataset_sha256=expected_dataset_sha256,
        expected_receipts_sha256=expected_receipts_sha256,
        expected_split=expected_split,
    )

def build_dataset_provenance(
    dataset_file: str | Path,
    receipts_file: str | Path,
    *,
    expected_dataset_sha256: str,
    expected_receipts_sha256: str,
    expected_split: str,
    output: str | Path,
) -> dict[str, Any]:
    """Create a pinned provenance manifest without overwriting existing output."""
    encoded, summary = _render_dataset_provenance(
        dataset_file, receipts_file,
        expected_dataset_sha256=expected_dataset_sha256,
        expected_receipts_sha256=expected_receipts_sha256,
        expected_split=expected_split,
    )
    _publish_create_only(output, encoded)
    return summary


def verify_dataset_provenance_bytes(
    manifest_raw: bytes,
    dataset_raw: bytes,
    receipts_raw: bytes,
    *,
    expected_manifest_sha256: str,
    expected_dataset_sha256: str,
    expected_receipts_sha256: str,
    expected_split: str,
) -> dict[str, Any]:
    """Verify three supplied snapshots without reopening any source path."""
    if type(expected_manifest_sha256) is not str or not _SHA256.fullmatch(expected_manifest_sha256):
        raise ValueError("invalid manifest SHA-256 pin")
    if type(manifest_raw) is not bytes or not 0 < len(manifest_raw) <= _MAX_FILE_BYTES:
        raise ValueError("empty or oversized provenance manifest")
    manifest_sha = hashlib.sha256(manifest_raw).hexdigest()
    if manifest_sha != expected_manifest_sha256:
        raise ValueError("provenance manifest SHA-256 mismatch")
    expected_raw, rebuilt = _render_dataset_provenance_bytes(
        dataset_raw, receipts_raw,
        expected_dataset_sha256=expected_dataset_sha256,
        expected_receipts_sha256=expected_receipts_sha256,
        expected_split=expected_split,
    )
    if manifest_raw != expected_raw:
        raise ValueError("provenance manifest content mismatch")
    return {
        "schema_version": "sre.grpo.dataset-provenance-verification/v1",
        "status": "CONTENT_MATCH",
        "manifest_sha256": manifest_sha,
        "dataset_sha256": rebuilt["dataset_sha256"],
        "receipt_ledger_sha256": rebuilt["receipt_ledger_sha256"],
        "split": rebuilt["split"],
        "episode_count": rebuilt["episode_count"],
        "source_authenticated": False,
        "independent_issuer_verified": False,
        "live_fault_injection_verified": False,
        "training_admission_authorized": False,
        "production_eligible": False,
    }


def verify_dataset_provenance(
    manifest_file: str | Path,
    dataset_file: str | Path,
    receipts_file: str | Path,
    *,
    expected_manifest_sha256: str,
    expected_dataset_sha256: str,
    expected_receipts_sha256: str,
    expected_split: str,
) -> dict[str, Any]:
    """Recompute and byte-compare a manifest from one read of each file."""
    manifest_raw = _read_regular(manifest_file, name="provenance manifest")
    dataset_raw = _read_regular(dataset_file, name="episode dataset")
    receipts_raw = _read_regular(receipts_file, name="import receipt ledger")
    return verify_dataset_provenance_bytes(
        manifest_raw, dataset_raw, receipts_raw,
        expected_manifest_sha256=expected_manifest_sha256,
        expected_dataset_sha256=expected_dataset_sha256,
        expected_receipts_sha256=expected_receipts_sha256,
        expected_split=expected_split,
    )
