"""Cryptographically authenticated GRPO dataset release approval.

The structural Release Gate is deliberately non-authorizing. This module
requires an out-of-band pinned keyring and an Ed25519 approval signature over
the exact Unified Dataset Release Receipt before returning train Episodes.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Mapping

from .grpo_training import load_episodes_bytes

_RELEASE_SCHEMA = "sre.grpo.dataset-release-receipt/v1"
_APPROVAL_SCHEMA = "sre.grpo.dataset-release-approval/v1"
_KEYRING_SCHEMA = "sre.grpo.approver-keyring/v1"
_SPLITS = ("train", "validation", "test")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z")
_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_KEYRING_KEYS = 64
_RELEASE_FIELDS = {
    "schema_version", "status", "datasets", "cross_split_audit", "approval",
    "source_authenticated", "live_fault_injection_verified",
    "semantic_near_duplicate_detection", "training_admission_authorized",
    "production_eligible",
}
_DATASET_FIELDS = {
    "dataset_sha256", "receipt_ledger_sha256", "provenance_manifest_sha256",
    "episode_count", "split", "provenance_status",
}
_AUDIT_FIELDS = {
    "schema_version", "status", "dataset_sha256", "episodes_by_split",
    "fault_families_by_split", "pairwise", "evidence_matching",
    "semantic_near_duplicate_detection", "independent_issuer_verified",
    "real_fault_verified", "model_runtime_verified",
    "training_admission_authorized", "production_eligible",
    "source_classification",
}
_PAIRWISE_FIELDS = {
    "episode_id_overlap", "fault_family_overlap",
    "evidence_content_overlap", "evidence_set_overlap",
}
_APPROVAL_FIELDS = {
    "schema_version", "approval_id", "decision", "key_id", "approver_id",
    "release_receipt_sha256", "train_dataset_sha256",
    "train_manifest_sha256", "train_receipt_ledger_sha256",
    "signature_ed25519",
}
_SIGNED_APPROVAL_FIELDS = _APPROVAL_FIELDS - {"signature_ed25519"}
_KEYRING_FIELDS = {"schema_version", "keys"}
_KEY_FIELDS = {
    "key_id", "approver_id", "role", "algorithm",
    "public_key_base64", "status",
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


def _limit_depth(raw: str, *, maximum: int = 32) -> None:
    depth = 0
    quoted = False
    escaped = False
    for char in raw:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > maximum:
                raise ValueError("JSON nesting exceeds approval contract limit")
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError("invalid JSON nesting")


def _strict_object(raw: bytes, *, name: str) -> dict[str, Any]:
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_FILE_BYTES:
        raise ValueError(f"empty or oversized {name}")
    try:
        text = raw.decode("utf-8")
        _limit_depth(text)
        value = json.loads(
            text, object_pairs_hook=_pairs, parse_constant=_reject_constant
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid {name} JSON") from exc
    if type(value) is not dict:
        raise ValueError(f"{name} must be a JSON object")
    return value


def _read_snapshot(
    path: str | Path, *, name: str
) -> tuple[bytes, tuple[int, int]]:
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise ValueError("secure no-follow admission reads unavailable")
    try:
        descriptor = os.open(
            path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            | getattr(os, "O_CLOEXEC", 0)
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
        before_identity = (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, before.st_ctime_ns,
        )
        after_identity = (
            after.st_dev, after.st_ino, after.st_size,
            after.st_mtime_ns, after.st_ctime_ns,
        )
        if before_identity != after_identity:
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


def _check_sha(value: Any, name: str) -> str:
    if type(value) is not str or not _SHA256.fullmatch(value):
        raise ValueError(f"invalid {name} SHA-256")
    return value


def _check_id(value: Any, name: str) -> str:
    if type(value) is not str or not _ID.fullmatch(value):
        raise ValueError(f"invalid {name}")
    return value


def _canonical(value: Mapping[str, Any]) -> bytes:
    try:
        encoded = json.dumps(
            dict(value), sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("approval payload is not canonical JSON data") from exc
    return (encoded + "\n").encode("utf-8")


def canonical_approval_payload(payload: Mapping[str, Any]) -> bytes:
    """Canonical bytes that the independent Ed25519 approver must sign."""
    if not isinstance(payload, Mapping) or set(payload) != _SIGNED_APPROVAL_FIELDS:
        raise ValueError("approval signing payload fields are incomplete or unknown")
    return _canonical(payload)


def _validate_release_receipt(
    release: dict[str, Any], *, release_sha256: str
) -> dict[str, Any]:
    if set(release) != _RELEASE_FIELDS:
        raise ValueError("release receipt fields do not match the signed release contract")
    if release["schema_version"] != _RELEASE_SCHEMA:
        raise ValueError("unsupported release receipt schema")
    if release["status"] != "STRUCTURAL_ACCEPTANCE_PENDING_INDEPENDENT_APPROVAL":
        raise ValueError("release receipt is not structurally accepted")
    for flag in (
        "source_authenticated", "live_fault_injection_verified",
        "training_admission_authorized", "production_eligible",
    ):
        if type(release[flag]) is not bool or release[flag] is not False:
            raise ValueError(f"release receipt structural flag must remain false: {flag}")
    if release["semantic_near_duplicate_detection"] is not False:
        raise ValueError("release receipt must not claim semantic near-duplicate detection")

    datasets = release["datasets"]
    if type(datasets) is not dict or set(datasets) != set(_SPLITS):
        raise ValueError("release receipt must contain exactly three split datasets")
    for split in _SPLITS:
        item = datasets[split]
        if type(item) is not dict or set(item) != _DATASET_FIELDS:
            raise ValueError(f"{split} release dataset fields are invalid")
        if item["split"] != split or item["provenance_status"] != "CONTENT_MATCH":
            raise ValueError(f"{split} provenance status is not CONTENT_MATCH")
        for field in (
            "dataset_sha256", "receipt_ledger_sha256",
            "provenance_manifest_sha256",
        ):
            _check_sha(item[field], f"{split} {field}")
        count = item["episode_count"]
        if type(count) is not int or count <= 0:
            raise ValueError(f"{split} Episode count must be a positive integer")

    audit = release["cross_split_audit"]
    if type(audit) is not dict or set(audit) != _AUDIT_FIELDS:
        raise ValueError("release structural audit fields are invalid")
    if (
        audit["schema_version"] != "sre.grpo.dataset-three-way-separation/v1"
        or audit["status"] != "THREE_WAY_STRUCTURALLY_SEPARATED"
    ):
        raise ValueError("release structural audit did not pass")
    if audit["dataset_sha256"] != {
        split: datasets[split]["dataset_sha256"] for split in _SPLITS
    }:
        raise ValueError("release audit dataset digests do not match split receipts")
    if audit["episodes_by_split"] != {
        split: datasets[split]["episode_count"] for split in _SPLITS
    }:
        raise ValueError("release audit Episode counts do not match split receipts")
    family_counts = audit["fault_families_by_split"]
    if type(family_counts) is not dict or set(family_counts) != set(_SPLITS):
        raise ValueError("release audit fault-family counts are incomplete")
    if any(
        type(family_counts[split]) is not int
        or not 1 <= family_counts[split] <= datasets[split]["episode_count"]
        for split in _SPLITS
    ):
        raise ValueError("release audit fault-family counts are invalid")
    if audit["evidence_matching"] != (
        "exact_casefold_whitespace_normalized_per_observation_and_set"
    ):
        raise ValueError("release audit evidence-matching contract is invalid")
    for field in (
        "semantic_near_duplicate_detection", "independent_issuer_verified",
        "real_fault_verified", "model_runtime_verified",
        "training_admission_authorized", "production_eligible",
    ):
        if type(audit[field]) is not bool or audit[field] is not False:
            raise ValueError(f"release audit must not claim {field}")
    if audit["source_classification"] != "UNVERIFIED_THREE_WAY_DATASET_SEPARATION_AUDIT":
        raise ValueError("release audit source classification is invalid")
    pairwise = audit["pairwise"]
    expected_pairs = {"train__validation", "train__test", "validation__test"}
    if type(pairwise) is not dict or set(pairwise) != expected_pairs:
        raise ValueError("release audit must contain all three split pairs")
    for pair, metrics in pairwise.items():
        if type(metrics) is not dict or set(metrics) != _PAIRWISE_FIELDS:
            raise ValueError(f"{pair} audit metrics are invalid")
        if any(type(value) is not int or value != 0 for value in metrics.values()):
            raise ValueError(f"{pair} structural leakage audit is not clean")

    import_approval = release["approval"]
    expected_approval_fields = {
        "status", "train_episode_count", "approval_sha256_bound_count",
        "issuer_identity_authenticated", "approval_artifacts_reopened_at_release",
        "independent_release_approval_required",
    }
    if type(import_approval) is not dict or set(import_approval) != expected_approval_fields:
        raise ValueError("release import-approval summary fields are invalid")
    train_count = datasets["train"]["episode_count"]
    if (
        import_approval["status"] != "IMPORT_APPROVAL_DIGESTS_BOUND"
        or type(import_approval["train_episode_count"]) is not int
        or import_approval["train_episode_count"] != train_count
        or type(import_approval["approval_sha256_bound_count"]) is not int
        or import_approval["approval_sha256_bound_count"] != train_count
        or import_approval["issuer_identity_authenticated"] is not False
        or import_approval["approval_artifacts_reopened_at_release"] is not False
        or import_approval["independent_release_approval_required"] is not True
    ):
        raise ValueError("release import-approval summary is incomplete")
    return {
        "release_receipt_sha256": release_sha256,
        "train_dataset_sha256": datasets["train"]["dataset_sha256"],
        "train_manifest_sha256": datasets["train"]["provenance_manifest_sha256"],
        "train_receipt_ledger_sha256": datasets["train"]["receipt_ledger_sha256"],
        "train_episode_count": train_count,
    }


def _validate_keyring(keyring: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if set(keyring) != _KEYRING_FIELDS or keyring["schema_version"] != _KEYRING_SCHEMA:
        raise ValueError("unsupported approver keyring schema or fields")
    keys = keyring["keys"]
    if type(keys) is not list or not 1 <= len(keys) <= _MAX_KEYRING_KEYS:
        raise ValueError("approver keyring must contain 1-64 keys")
    indexed: dict[str, dict[str, Any]] = {}
    for item in keys:
        if type(item) is not dict or set(item) != _KEY_FIELDS:
            raise ValueError("approver key entry fields are invalid")
        key_id = _check_id(item["key_id"], "key_id")
        _check_id(item["approver_id"], "approver_id")
        if key_id in indexed:
            raise ValueError(f"duplicate approver key_id: {key_id}")
        if item["role"] != "dataset_release_approver":
            raise ValueError(f"approver key has invalid role: {key_id}")
        if item["algorithm"] != "Ed25519":
            raise ValueError(f"approver key has unsupported algorithm: {key_id}")
        if item["status"] not in ("active", "revoked"):
            raise ValueError(f"approver key has invalid status: {key_id}")
        encoded = item["public_key_base64"]
        if type(encoded) is not str:
            raise ValueError(f"invalid public key encoding: {key_id}")
        try:
            public_bytes = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError(f"invalid public key encoding: {key_id}") from exc
        if len(public_bytes) != 32:
            raise ValueError(f"Ed25519 public key must be 32 bytes: {key_id}")
        indexed[key_id] = {**item, "_public_key_bytes": public_bytes}
    return indexed


def verify_training_admission(
    release_receipt_file: str | Path,
    approval_file: str | Path,
    keyring_file: str | Path,
    train_dataset_file: str | Path,
    *,
    expected_release_receipt_sha256: str,
    expected_approval_sha256: str,
    expected_keyring_sha256: str,
) -> dict[str, Any]:
    """Verify signed independent approval and return only the pinned train Episodes.

    The caller must source all three expected digests from trusted deployment
    configuration, not from the same untrusted delivery directory.
    """
    expected_release = _check_sha(
        expected_release_receipt_sha256, "release receipt"
    )
    expected_approval = _check_sha(expected_approval_sha256, "approval")
    expected_keyring = _check_sha(expected_keyring_sha256, "keyring")

    paths = {
        "release receipt": Path(release_receipt_file),
        "approval": Path(approval_file),
        "keyring": Path(keyring_file),
        "train dataset": Path(train_dataset_file),
    }
    path_keys = [Path(os.path.abspath(path)) for path in paths.values()]
    if len(set(path_keys)) != len(path_keys):
        raise ValueError("release, approval, keyring and train dataset paths must be distinct")

    snapshots: dict[str, bytes] = {}
    identities: set[tuple[int, int]] = set()
    for name, path in paths.items():
        raw, inode = _read_snapshot(path, name=name)
        if inode in identities:
            raise ValueError("release, approval, keyring and train dataset must be distinct files")
        identities.add(inode)
        snapshots[name] = raw

    release_raw = snapshots["release receipt"]
    approval_raw = snapshots["approval"]
    keyring_raw = snapshots["keyring"]
    train_raw = snapshots["train dataset"]

    release_sha = hashlib.sha256(release_raw).hexdigest()
    approval_sha = hashlib.sha256(approval_raw).hexdigest()
    keyring_sha = hashlib.sha256(keyring_raw).hexdigest()
    if release_sha != expected_release:
        raise ValueError("release receipt SHA-256 mismatch")
    if approval_sha != expected_approval:
        raise ValueError("approval SHA-256 mismatch")
    if keyring_sha != expected_keyring:
        raise ValueError("approver keyring SHA-256 mismatch")

    release = _strict_object(release_raw, name="release receipt")
    release_claims = _validate_release_receipt(release, release_sha256=release_sha)
    approval = _strict_object(approval_raw, name="release approval")
    if set(approval) != _APPROVAL_FIELDS:
        raise ValueError("release approval fields are incomplete or unknown")
    if approval["schema_version"] != _APPROVAL_SCHEMA:
        raise ValueError("unsupported release approval schema")
    _check_id(approval["approval_id"], "approval_id")
    _check_id(approval["key_id"], "key_id")
    _check_id(approval["approver_id"], "approver_id")
    for field in (
        "release_receipt_sha256", "train_dataset_sha256",
        "train_manifest_sha256", "train_receipt_ledger_sha256",
    ):
        _check_sha(approval[field], field)

    signature_text = approval["signature_ed25519"]
    if type(signature_text) is not str:
        raise ValueError("invalid Ed25519 approval signature encoding")
    try:
        signature = base64.b64decode(signature_text, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid Ed25519 approval signature encoding") from exc
    if len(signature) != 64:
        raise ValueError("Ed25519 approval signature must be 64 bytes")

    keyring = _strict_object(keyring_raw, name="approver keyring")
    indexed_keys = _validate_keyring(keyring)
    key = indexed_keys.get(approval["key_id"])
    if key is None:
        raise ValueError("approval key_id is absent from trusted keyring")
    if key["status"] != "active":
        raise ValueError("approval signing key is not active")
    if key["approver_id"] != approval["approver_id"]:
        raise ValueError("approval approver_id does not match trusted key identity")

    payload = {field: approval[field] for field in _SIGNED_APPROVAL_FIELDS}
    signed_bytes = canonical_approval_payload(payload)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise ValueError(
            "Ed25519 verification requires the cryptography trust extra"
        ) from exc
    try:
        Ed25519PublicKey.from_public_bytes(key["_public_key_bytes"]).verify(
            signature, signed_bytes
        )
    except (InvalidSignature, ValueError) as exc:
        raise ValueError("independent release approval signature verification failed") from exc

    # Interpret the decision and release bindings only after authenticating
    # the signed payload, so tampering cannot masquerade as a genuine denial.
    if approval["decision"] != "APPROVE":
        raise ValueError("independent release approval decision is not APPROVE")
    for field in (
        "release_receipt_sha256", "train_dataset_sha256",
        "train_manifest_sha256", "train_receipt_ledger_sha256",
    ):
        if approval[field] != release_claims[field]:
            raise ValueError(f"approval does not bind exact release {field}")

    train_sha = hashlib.sha256(train_raw).hexdigest()
    if train_sha != release_claims["train_dataset_sha256"]:
        raise ValueError("train dataset SHA-256 does not match signed release receipt")
    episodes = load_episodes_bytes(train_raw)
    if len(episodes) != release_claims["train_episode_count"]:
        raise ValueError("train Episode count does not match signed release receipt")
    if any(episode.split != "train" for episode in episodes):
        raise ValueError("authorized train dataset contains a non-train Episode")

    return {
        "schema_version": "sre.grpo.training-admission/v1",
        "status": "TRAINING_ADMISSION_AUTHORIZED",
        "release_receipt_sha256": release_sha,
        "approval_sha256": approval_sha,
        "keyring_sha256": keyring_sha,
        "train_dataset_sha256": train_sha,
        "train_manifest_sha256": release_claims["train_manifest_sha256"],
        "train_receipt_ledger_sha256": release_claims["train_receipt_ledger_sha256"],
        "approver_id": approval["approver_id"],
        "key_id": approval["key_id"],
        "episode_count": len(episodes),
        "episodes": episodes,
        "training_admission_authorized": True,
        "production_eligible": False,
        "source_authenticated": False,
        "live_fault_injection_verified": False,
        "model_runtime_independently_verified": False,
    }


def build_release_approval_payload(
    release_receipt_file: str | Path,
    *,
    expected_release_receipt_sha256: str,
    approval_id: str,
    key_id: str,
    approver_id: str,
) -> dict[str, Any]:
    """Build the unsigned canonical payload for a separate offline signer."""
    expected = _check_sha(expected_release_receipt_sha256, "release receipt")
    _check_id(approval_id, "approval_id")
    _check_id(key_id, "key_id")
    _check_id(approver_id, "approver_id")
    raw, _ = _read_snapshot(release_receipt_file, name="release receipt")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected:
        raise ValueError("release receipt SHA-256 mismatch")
    release = _strict_object(raw, name="release receipt")
    claims = _validate_release_receipt(release, release_sha256=digest)
    return {
        "schema_version": _APPROVAL_SCHEMA,
        "approval_id": approval_id,
        "decision": "APPROVE",
        "key_id": key_id,
        "approver_id": approver_id,
        "release_receipt_sha256": digest,
        "train_dataset_sha256": claims["train_dataset_sha256"],
        "train_manifest_sha256": claims["train_manifest_sha256"],
        "train_receipt_ledger_sha256": claims["train_receipt_ledger_sha256"],
    }
