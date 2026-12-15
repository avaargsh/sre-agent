"""Independent Ed25519 approval is required before GRPO train admission."""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentic_aiops.grpo_dataset_approval import verify_training_admission


ROOT = Path(__file__).resolve().parents[1]


def _canonical(value: dict) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode("utf-8")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _episode() -> dict:
    return {
        "schema_version": "sre.grpo.episode/v1",
        "episode_id": "train-episode-1",
        "fault_family": "pod-crashloop",
        "split": "train",
        "alert": "Pod restart count increased",
        "observations": [{
            "evidence_id": "ev-1",
            "tool": "kubernetes.get_pods",
            "text": "Container restarted after BackOff",
        }],
        "oracle": {
            "answerable": True,
            "root_cause_id": "controlled_crashloop",
            "required_evidence_ids": ["ev-1"],
        },
    }


def make_admission(tmp_path: Path) -> dict:
    train_raw = _canonical(_episode())
    train_dataset = tmp_path / "train.jsonl"
    train_dataset.write_bytes(train_raw)
    train_sha = _sha(train_raw)
    validation_sha = "1" * 64
    test_sha = "2" * 64
    train_manifest_sha = "3" * 64
    train_receipts_sha = "4" * 64

    pair = {
        "episode_id_overlap": 0,
        "fault_family_overlap": 0,
        "evidence_content_overlap": 0,
        "evidence_set_overlap": 0,
    }
    release = {
        "schema_version": "sre.grpo.dataset-release-receipt/v1",
        "status": "STRUCTURAL_ACCEPTANCE_PENDING_INDEPENDENT_APPROVAL",
        "datasets": {
            "train": {
                "dataset_sha256": train_sha,
                "receipt_ledger_sha256": train_receipts_sha,
                "provenance_manifest_sha256": train_manifest_sha,
                "episode_count": 1,
                "split": "train",
                "provenance_status": "CONTENT_MATCH",
            },
            "validation": {
                "dataset_sha256": validation_sha,
                "receipt_ledger_sha256": "5" * 64,
                "provenance_manifest_sha256": "6" * 64,
                "episode_count": 1,
                "split": "validation",
                "provenance_status": "CONTENT_MATCH",
            },
            "test": {
                "dataset_sha256": test_sha,
                "receipt_ledger_sha256": "7" * 64,
                "provenance_manifest_sha256": "8" * 64,
                "episode_count": 1,
                "split": "test",
                "provenance_status": "CONTENT_MATCH",
            },
        },
        "cross_split_audit": {
            "schema_version": "sre.grpo.dataset-three-way-separation/v1",
            "status": "THREE_WAY_STRUCTURALLY_SEPARATED",
            "dataset_sha256": {
                "train": train_sha, "validation": validation_sha, "test": test_sha,
            },
            "episodes_by_split": {"train": 1, "validation": 1, "test": 1},
            "fault_families_by_split": {"train": 1, "validation": 1, "test": 1},
            "pairwise": {
                "train__validation": dict(pair),
                "train__test": dict(pair),
                "validation__test": dict(pair),
            },
            "evidence_matching": "exact_casefold_whitespace_normalized_per_observation_and_set",
            "semantic_near_duplicate_detection": False,
            "independent_issuer_verified": False,
            "real_fault_verified": False,
            "model_runtime_verified": False,
            "training_admission_authorized": False,
            "production_eligible": False,
            "source_classification": "UNVERIFIED_THREE_WAY_DATASET_SEPARATION_AUDIT",
        },
        "approval": {
            "status": "IMPORT_APPROVAL_DIGESTS_BOUND",
            "train_episode_count": 1,
            "approval_sha256_bound_count": 1,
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
    release_raw = _canonical(release)
    release_file = tmp_path / "release.json"
    release_file.write_bytes(release_raw)
    release_sha = _sha(release_raw)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    keyring = {
        "schema_version": "sre.grpo.approver-keyring/v1",
        "keys": [{
            "key_id": "dataset-release-key-2026",
            "approver_id": "independent-data-owner",
            "role": "dataset_release_approver",
            "algorithm": "Ed25519",
            "public_key_base64": base64.b64encode(public_key).decode("ascii"),
            "status": "active",
        }],
    }
    keyring_raw = _canonical(keyring)
    keyring_file = tmp_path / "keyring.json"
    keyring_file.write_bytes(keyring_raw)

    payload = {
        "schema_version": "sre.grpo.dataset-release-approval/v1",
        "approval_id": "release-approval-001",
        "decision": "APPROVE",
        "key_id": "dataset-release-key-2026",
        "approver_id": "independent-data-owner",
        "release_receipt_sha256": release_sha,
        "train_dataset_sha256": train_sha,
        "train_manifest_sha256": train_manifest_sha,
        "train_receipt_ledger_sha256": train_receipts_sha,
    }
    signature = private_key.sign(_canonical(payload))
    approval = {
        **payload,
        "signature_ed25519": base64.b64encode(signature).decode("ascii"),
    }
    approval_raw = _canonical(approval)
    approval_file = tmp_path / "approval.json"
    approval_file.write_bytes(approval_raw)

    return {
        "train_dataset": train_dataset,
        "release_file": release_file,
        "approval_file": approval_file,
        "keyring_file": keyring_file,
        "release_sha": release_sha,
        "approval_sha": _sha(approval_raw),
        "keyring_sha": _sha(keyring_raw),
        "release": release,
        "approval": approval,
        "keyring": keyring,
        "private_key": private_key,
    }


def verify(bundle: dict) -> dict:
    return verify_training_admission(
        bundle["release_file"],
        bundle["approval_file"],
        bundle["keyring_file"],
        bundle["train_dataset"],
        expected_release_receipt_sha256=bundle["release_sha"],
        expected_approval_sha256=bundle["approval_sha"],
        expected_keyring_sha256=bundle["keyring_sha"],
    )


def _rewrite_approval(bundle: dict, approval: dict, *, resign: bool = True) -> None:
    value = dict(approval)
    value.pop("signature_ed25519", None)
    if resign:
        signature = bundle["private_key"].sign(_canonical(value))
        value["signature_ed25519"] = base64.b64encode(signature).decode("ascii")
    else:
        value["signature_ed25519"] = approval["signature_ed25519"]
    raw = _canonical(value)
    bundle["approval_file"].write_bytes(raw)
    bundle["approval_sha"] = _sha(raw)


def test_signed_independent_release_approval_authorizes_only_pinned_train_snapshot(tmp_path):
    bundle = make_admission(tmp_path)
    result = verify(bundle)

    assert result["status"] == "TRAINING_ADMISSION_AUTHORIZED"
    assert result["training_admission_authorized"] is True
    assert result["production_eligible"] is False
    assert result["approver_id"] == "independent-data-owner"
    assert result["episode_count"] == 1
    assert len(result["episodes"]) == 1
    assert result["episodes"][0].split == "train"
    assert result["train_dataset_sha256"] == bundle["release"]["datasets"]["train"]["dataset_sha256"]


@pytest.mark.parametrize("field,value", [
    ("decision", "APPROVE_WITH_CHANGES"),
    ("train_dataset_sha256", "f" * 64),
])
def test_unsigned_or_modified_approval_is_rejected(tmp_path, field, value):
    bundle = make_admission(tmp_path)
    approval = dict(bundle["approval"])
    approval[field] = value
    _rewrite_approval(bundle, approval, resign=False)
    with pytest.raises(ValueError, match="signature"):
        verify(bundle)


def test_valid_signature_does_not_authorize_non_approve_decision(tmp_path):
    bundle = make_admission(tmp_path)
    approval = dict(bundle["approval"], decision="APPROVE_WITH_CHANGES")
    _rewrite_approval(bundle, approval)
    with pytest.raises(ValueError, match="decision is not APPROVE"):
        verify(bundle)


def test_approval_must_bind_exact_release_receipt_and_all_train_artifact_digests(tmp_path):
    for field in (
        "release_receipt_sha256",
        "train_dataset_sha256",
        "train_manifest_sha256",
        "train_receipt_ledger_sha256",
    ):
        case_dir = tmp_path / field
        case_dir.mkdir()
        bundle = make_admission(case_dir)
        approval = dict(bundle["approval"])
        approval[field] = "f" * 64
        _rewrite_approval(bundle, approval)
        with pytest.raises(ValueError, match="bind|signature"):
            verify(bundle)


def test_revoked_key_and_wrong_approver_role_are_rejected(tmp_path):
    bundle = make_admission(tmp_path)
    keyring = dict(bundle["keyring"])
    keyring["keys"] = [dict(keyring["keys"][0], status="revoked")]
    raw = _canonical(keyring)
    bundle["keyring_file"].write_bytes(raw)
    bundle["keyring_sha"] = _sha(raw)
    with pytest.raises(ValueError, match="active"):
        verify(bundle)

    keyring["keys"] = [dict(keyring["keys"][0], status="active", role="dataset_importer")]
    raw = _canonical(keyring)
    bundle["keyring_file"].write_bytes(raw)
    bundle["keyring_sha"] = _sha(raw)
    with pytest.raises(ValueError, match="role"):
        verify(bundle)


@pytest.mark.parametrize("pin", ["release_sha", "approval_sha", "keyring_sha"])
def test_external_trust_pins_are_mandatory(tmp_path, pin):
    bundle = make_admission(tmp_path)
    bundle[pin] = "0" * 64
    with pytest.raises(ValueError, match="SHA-256"):
        verify(bundle)


def test_train_dataset_must_match_signed_release_digest_and_be_train_only(tmp_path):
    bundle = make_admission(tmp_path)
    bundle["train_dataset"].write_bytes(_canonical({
        **_episode(), "episode_id": "tampered-train",
    }))
    with pytest.raises(ValueError, match="dataset SHA-256"):
        verify(bundle)


def test_release_receipt_with_false_or_incomplete_structural_audit_is_rejected(tmp_path):
    bundle = make_admission(tmp_path)
    release = dict(bundle["release"])
    release["cross_split_audit"] = dict(release["cross_split_audit"], status="FAILED")
    raw = _canonical(release)
    bundle["release_file"].write_bytes(raw)
    bundle["release_sha"] = _sha(raw)
    with pytest.raises(ValueError, match="structural"):
        verify(bundle)


def test_missing_approval_or_symlink_inputs_fail_closed(tmp_path):
    bundle = make_admission(tmp_path)
    bundle["approval_file"].unlink()
    with pytest.raises((OSError, ValueError)):
        verify(bundle)

    second = tmp_path / "second"
    second.mkdir()
    bundle = make_admission(second)
    alias = tmp_path / "approval-link.json"
    alias.symlink_to(bundle["approval_file"])
    bundle["approval_file"] = alias
    with pytest.raises(ValueError, match="regular|symlink"):
        verify(bundle)


def test_unsigned_payload_builder_binds_exact_release_and_train_hashes(tmp_path):
    from agentic_aiops.grpo_dataset_approval import (
        build_release_approval_payload,
        canonical_approval_payload,
    )

    bundle = make_admission(tmp_path)
    payload = build_release_approval_payload(
        bundle["release_file"],
        expected_release_receipt_sha256=bundle["release_sha"],
        approval_id="release-approval-002",
        key_id="dataset-release-key-2026",
        approver_id="independent-data-owner",
    )
    assert payload["release_receipt_sha256"] == bundle["release_sha"]
    assert payload["train_dataset_sha256"] == bundle["release"]["datasets"]["train"]["dataset_sha256"]
    assert payload["train_manifest_sha256"] == bundle["release"]["datasets"]["train"]["provenance_manifest_sha256"]
    assert payload["train_receipt_ledger_sha256"] == bundle["release"]["datasets"]["train"]["receipt_ledger_sha256"]
    assert canonical_approval_payload(payload) == _canonical(payload)


def test_approval_payload_cli_emits_exact_canonical_signing_bytes(tmp_path):
    bundle = make_admission(tmp_path)
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/build_grpo_release_approval_payload.py"),
            "--release-receipt", str(bundle["release_file"]),
            "--expected-release-receipt-sha256", bundle["release_sha"],
            "--approval-id", "cli-approval-001",
            "--key-id", "dataset-release-key-2026",
            "--approver-id", "independent-data-owner",
        ],
        cwd=ROOT, capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    payload = {
        "schema_version": "sre.grpo.dataset-release-approval/v1",
        "approval_id": "cli-approval-001",
        "decision": "APPROVE",
        "key_id": "dataset-release-key-2026",
        "approver_id": "independent-data-owner",
        "release_receipt_sha256": bundle["release_sha"],
        "train_dataset_sha256": bundle["release"]["datasets"]["train"]["dataset_sha256"],
        "train_manifest_sha256": bundle["release"]["datasets"]["train"]["provenance_manifest_sha256"],
        "train_receipt_ledger_sha256": bundle["release"]["datasets"]["train"]["receipt_ledger_sha256"],
    }
    assert result.stdout == _canonical(payload)
