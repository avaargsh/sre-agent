"""Cross-file SRE GRPO dataset split and leakage audit.

This is a structural integrity check only. It does not authenticate a data
issuer, establish that a fault occurred, or authorize model training/release.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from .grpo_import import _verify_pin
from .grpo_training import load_episodes_bytes

_MAX_FILE_BYTES = 4 * 1024 * 1024


def _normalise(value: str) -> str:
    return " ".join(value.casefold().split())


def _evidence_fingerprint(episode: Any) -> str:
    observations = sorted(
        (item.tool, _normalise(item.text)) for item in episode.observations
    )
    payload = json.dumps(
        observations, ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _read_dataset(
    path: str | Path, *, name: str, expected_sha256: str
) -> tuple[str, tuple[Any, ...]]:
    """Read, pin and parse one regular file without following symlinks."""
    source = Path(path)
    if source.is_symlink():
        raise ValueError(f"{name} must be a regular non-symlink file")

    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise ValueError(
            f"{name} must be a readable regular non-symlink file"
        ) from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(f"{name} must be a regular non-symlink file")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(_MAX_FILE_BYTES + 1)
    finally:
        os.close(descriptor)

    if not raw or len(raw) > _MAX_FILE_BYTES:
        raise ValueError(f"empty or oversized {name}")
    digest = _verify_pin(raw, expected_sha256, f"{name}_sha256")
    return digest, load_episodes_bytes(raw)


def audit_dataset_separation(
    training_dataset: str | Path,
    holdout_dataset: str | Path,
    *,
    expected_training_sha256: str,
    expected_holdout_sha256: str,
    holdout_split: str = "test",
) -> dict[str, Any]:
    """Require disjoint train and holdout files before model experiments.

    Enforces split purity, unique episode identity, disjoint fault families,
    and no exact normalized evidence-set reuse across the file boundary.
    Evidence matching is exact after case/whitespace normalization; it is not
    semantic near-duplicate detection.
    """
    if holdout_split not in ("validation", "test"):
        raise ValueError("holdout_split must be validation or test")

    train_path = Path(training_dataset)
    holdout_path = Path(holdout_dataset)
    if train_path.resolve() == holdout_path.resolve():
        raise ValueError("training and holdout dataset paths must be distinct")

    train_sha, train = _read_dataset(
        train_path,
        name="training_dataset",
        expected_sha256=expected_training_sha256,
    )
    holdout_sha, holdout = _read_dataset(
        holdout_path,
        name="holdout_dataset",
        expected_sha256=expected_holdout_sha256,
    )
    if not train or not holdout:
        raise ValueError("training and holdout datasets must both be non-empty")
    if any(ep.split != "train" for ep in train):
        raise ValueError("training dataset may contain only train Episodes")
    if any(ep.split != holdout_split for ep in holdout):
        raise ValueError(
            f"holdout dataset may contain only {holdout_split} Episodes"
        )

    train_ids = {ep.episode_id for ep in train}
    holdout_ids = {ep.episode_id for ep in holdout}
    id_overlap = train_ids & holdout_ids
    if id_overlap:
        raise ValueError(
            f"episode_id leakage across files: {len(id_overlap)} collision(s)"
        )

    train_families = {ep.fault_family for ep in train}
    holdout_families = {ep.fault_family for ep in holdout}
    family_overlap = train_families & holdout_families
    if family_overlap:
        raise ValueError(
            f"fault_family leakage across files: {len(family_overlap)} collision(s)"
        )

    train_evidence = {_evidence_fingerprint(ep) for ep in train}
    holdout_evidence = {_evidence_fingerprint(ep) for ep in holdout}
    evidence_overlap = train_evidence & holdout_evidence
    if evidence_overlap:
        raise ValueError(
            "evidence-content leakage across files: "
            f"{len(evidence_overlap)} collision(s)"
        )

    return {
        "schema_version": "sre.grpo.dataset-separation-audit/v1",
        "status": "STRUCTURALLY_SEPARATED",
        "training_dataset_sha256": train_sha,
        "holdout_dataset_sha256": holdout_sha,
        "holdout_split": holdout_split,
        "training_cases": len(train),
        "holdout_cases": len(holdout),
        "training_fault_families": len(train_families),
        "holdout_fault_families": len(holdout_families),
        "episode_id_overlap": 0,
        "fault_family_overlap": 0,
        "evidence_content_overlap": 0,
        "evidence_matching": "exact_casefold_whitespace_normalized",
        "semantic_near_duplicate_detection": False,
        "independent_issuer_verified": False,
        "real_fault_verified": False,
        "model_runtime_verified": False,
        "training_admission_authorized": False,
        "production_eligible": False,
        "source_classification": "UNVERIFIED_DATASET_SEPARATION_AUDIT",
    }
