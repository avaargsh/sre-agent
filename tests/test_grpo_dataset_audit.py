"""Cross-file GRPO dataset isolation and leakage regression tests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from agentic_aiops.grpo_dataset_audit import audit_dataset_separation

ROOT = Path(__file__).resolve().parents[1]


def episode(episode_id, family, split, text, alert=None):
    return {
        "schema_version": "sre.grpo.episode/v1",
        "episode_id": episode_id,
        "fault_family": family,
        "split": split,
        "alert": alert or f"Alert {episode_id}",
        "observations": [{
            "evidence_id": "ev1",
            "tool": "kubernetes.get_pods",
            "text": text,
        }],
        "oracle": {
            "answerable": True,
            "root_cause_id": "cause",
            "required_evidence_ids": ["ev1"],
        },
    }


def write_jsonl(path, rows):
    path.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit(train, holdout, split="test"):
    return audit_dataset_separation(
        train,
        holdout,
        expected_training_sha256=hashlib.sha256(train.read_bytes()).hexdigest(),
        expected_holdout_sha256=hashlib.sha256(holdout.read_bytes()).hexdigest(),
        holdout_split=split,
    )


def pair(tmp_path, train_rows=None, holdout_rows=None):
    train = tmp_path / "train.jsonl"
    holdout = tmp_path / "holdout.jsonl"
    write_jsonl(
        train,
        train_rows or [episode("tr1", "train-family", "train", "training evidence")],
    )
    write_jsonl(
        holdout,
        holdout_rows or [episode("te1", "test-family", "test", "holdout evidence")],
    )
    return train, holdout


def test_disjoint_files_are_structurally_accepted(tmp_path):
    train, holdout = pair(tmp_path)
    report = audit(train, holdout)
    assert report["status"] == "STRUCTURALLY_SEPARATED"
    assert report["training_cases"] == 1
    assert report["holdout_cases"] == 1
    assert report["episode_id_overlap"] == 0
    assert report["fault_family_overlap"] == 0
    assert report["evidence_content_overlap"] == 0
    assert report["training_admission_authorized"] is False
    assert report["production_eligible"] is False


def test_rejects_wrong_split_purity(tmp_path):
    train, holdout = pair(
        tmp_path, train_rows=[episode("tr1", "train-family", "test", "a")]
    )
    with pytest.raises(ValueError, match="only train"):
        audit(train, holdout)

    train, holdout = pair(
        tmp_path, holdout_rows=[episode("te1", "test-family", "validation", "b")]
    )
    with pytest.raises(ValueError, match="only test"):
        audit(train, holdout)


def test_rejects_cross_file_episode_id_collision(tmp_path):
    train, holdout = pair(
        tmp_path,
        holdout_rows=[episode("tr1", "other-family", "test", "different evidence")],
    )
    with pytest.raises(ValueError, match="episode_id leakage"):
        audit(train, holdout)


def test_rejects_cross_file_fault_family_collision(tmp_path):
    train, holdout = pair(
        tmp_path,
        holdout_rows=[episode("te1", "train-family", "test", "different evidence")],
    )
    with pytest.raises(ValueError, match="fault_family leakage"):
        audit(train, holdout)


def test_rejects_same_evidence_after_case_whitespace_normalization(tmp_path):
    train, holdout = pair(
        tmp_path,
        train_rows=[episode("tr1", "train-family", "train", "Pod OOMKilled   at node")],
        holdout_rows=[episode("te1", "test-family", "test", " pod oomkilled at NODE ")],
    )
    with pytest.raises(ValueError, match="evidence-content leakage"):
        audit(train, holdout)


def test_rejects_digest_mismatch_and_alias_path(tmp_path):
    train, holdout = pair(tmp_path)
    with pytest.raises(ValueError, match="mismatch"):
        audit_dataset_separation(
            train,
            holdout,
            expected_training_sha256="0" * 64,
            expected_holdout_sha256=hashlib.sha256(holdout.read_bytes()).hexdigest(),
        )
    digest = hashlib.sha256(train.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="paths must be distinct"):
        audit_dataset_separation(
            train,
            train,
            expected_training_sha256=digest,
            expected_holdout_sha256=digest,
        )


def test_rejects_symlink_inputs(tmp_path):
    train, holdout = pair(tmp_path)
    link = tmp_path / "holdout-link.jsonl"
    link.symlink_to(holdout)
    with pytest.raises(ValueError, match="non-symlink"):
        audit_dataset_separation(
            train,
            link,
            expected_training_sha256=hashlib.sha256(train.read_bytes()).hexdigest(),
            expected_holdout_sha256=hashlib.sha256(holdout.read_bytes()).hexdigest(),
        )


def test_validation_split_is_supported_but_mixed_split_is_not(tmp_path):
    train, holdout = pair(
        tmp_path,
        holdout_rows=[episode("val1", "validation-family", "validation", "validation evidence")],
    )
    assert audit(train, holdout, split="validation")["holdout_split"] == "validation"

    write_jsonl(holdout, [
        episode("val1", "validation-family", "validation", "validation evidence"),
        episode("test1", "test-family", "test", "test evidence"),
    ])
    with pytest.raises(ValueError, match="only validation"):
        audit(train, holdout, split="validation")


def test_committed_synthetic_train_and_paired_holdout_are_separate(tmp_path):
    source = ROOT / "benchmarks/grpo/synthetic-episodes.jsonl"
    train_rows = []
    for line in source.read_text(encoding="utf-8").splitlines():
        if line:
            row = json.loads(line)
            if row["split"] == "train":
                train_rows.append(row)
    assert len(train_rows) == 1

    train = tmp_path / "committed-train.jsonl"
    write_jsonl(train, train_rows)
    holdout = ROOT / "benchmarks/grpo/diagnostic-pairs-holdout.jsonl"
    report = audit_dataset_separation(
        train,
        holdout,
        expected_training_sha256=hashlib.sha256(train.read_bytes()).hexdigest(),
        expected_holdout_sha256="62e9986378bbb3b495b042e9fd092c5df149a942c8eefb9bfdcf06f73a8d794c",
    )
    assert report["training_cases"] == 1
    assert report["holdout_cases"] == 12
    assert report["training_fault_families"] == 1
    assert report["holdout_fault_families"] == 6
    assert report["semantic_near_duplicate_detection"] is False
