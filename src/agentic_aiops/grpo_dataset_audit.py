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


def _observation_fingerprint(observation: Any) -> str:
    payload = json.dumps(
        (observation.tool, _normalise(observation.text)),
        ensure_ascii=False,
        separators=(",", ":"),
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


def audit_dataset_splits(
    train_dataset: str | Path,
    validation_dataset: str | Path,
    test_dataset: str | Path,
    *,
    expected_train_sha256: str,
    expected_validation_sha256: str,
    expected_test_sha256: str,
) -> dict[str, Any]:
    """Audit all three immutable split files pairwise.

    In addition to Episode IDs and fault families, this checks both complete
    observation-set reuse and any individual observation reused across splits.
    Matching is exact after case-folding and whitespace normalization; semantic
    paraphrase detection is deliberately not claimed.
    """
    inputs = {
        "train": (Path(train_dataset), expected_train_sha256),
        "validation": (Path(validation_dataset), expected_validation_sha256),
        "test": (Path(test_dataset), expected_test_sha256),
    }
    resolved = [path.resolve(strict=True) for path, _ in inputs.values()]
    if len(set(resolved)) != len(resolved):
        raise ValueError("train, validation and test dataset paths must be distinct")

    loaded: dict[str, tuple[str, tuple[Any, ...]]] = {}
    for split, (path, expected_sha) in inputs.items():
        digest, episodes = _read_dataset(
            path, name=f"{split}_dataset", expected_sha256=expected_sha
        )
        if not episodes:
            raise ValueError(f"{split} dataset must be non-empty")
        if any(episode.split != split for episode in episodes):
            raise ValueError(f"{split} dataset may contain only {split} Episodes")
        loaded[split] = (digest, episodes)

    pairwise: dict[str, dict[str, int]] = {}
    pairs = (
        ("train", "validation"),
        ("train", "test"),
        ("validation", "test"),
    )
    for left_name, right_name in pairs:
        left = loaded[left_name][1]
        right = loaded[right_name][1]
        left_ids = {episode.episode_id for episode in left}
        right_ids = {episode.episode_id for episode in right}
        id_overlap = left_ids & right_ids
        if id_overlap:
            raise ValueError(
                f"episode_id leakage between {left_name} and {right_name}: "
                f"{len(id_overlap)} collision(s)"
            )

        left_families = {episode.fault_family for episode in left}
        right_families = {episode.fault_family for episode in right}
        family_overlap = left_families & right_families
        if family_overlap:
            raise ValueError(
                f"fault_family leakage between {left_name} and {right_name}: "
                f"{len(family_overlap)} collision(s)"
            )

        left_observations = {
            _observation_fingerprint(observation)
            for episode in left for observation in episode.observations
        }
        right_observations = {
            _observation_fingerprint(observation)
            for episode in right for observation in episode.observations
        }
        evidence_overlap = left_observations & right_observations
        if evidence_overlap:
            raise ValueError(
                f"evidence-content leakage between {left_name} and {right_name}: "
                f"{len(evidence_overlap)} collision(s)"
            )

        left_sets = {_evidence_fingerprint(episode) for episode in left}
        right_sets = {_evidence_fingerprint(episode) for episode in right}
        evidence_set_overlap = left_sets & right_sets
        if evidence_set_overlap:
            raise ValueError(
                f"evidence-set leakage between {left_name} and {right_name}: "
                f"{len(evidence_set_overlap)} collision(s)"
            )

        pairwise[f"{left_name}__{right_name}"] = {
            "episode_id_overlap": 0,
            "fault_family_overlap": 0,
            "evidence_content_overlap": 0,
            "evidence_set_overlap": 0,
        }

    return {
        "schema_version": "sre.grpo.dataset-three-way-separation/v1",
        "status": "THREE_WAY_STRUCTURALLY_SEPARATED",
        "dataset_sha256": {
            split: loaded[split][0] for split in ("train", "validation", "test")
        },
        "episodes_by_split": {
            split: len(loaded[split][1]) for split in ("train", "validation", "test")
        },
        "fault_families_by_split": {
            split: len({episode.fault_family for episode in loaded[split][1]})
            for split in ("train", "validation", "test")
        },
        "pairwise": pairwise,
        "evidence_matching": "exact_casefold_whitespace_normalized_per_observation_and_set",
        "semantic_near_duplicate_detection": False,
        "independent_issuer_verified": False,
        "real_fault_verified": False,
        "model_runtime_verified": False,
        "training_admission_authorized": False,
        "production_eligible": False,
        "source_classification": "UNVERIFIED_THREE_WAY_DATASET_SEPARATION_AUDIT",
    }
