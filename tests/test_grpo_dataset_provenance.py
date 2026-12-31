from __future__ import annotations
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
import pytest
from agentic_aiops.grpo_dataset_audit import audit_dataset_separation
from agentic_aiops.grpo_dataset_provenance import build_dataset_provenance

ROOT = Path(__file__).resolve().parents[1]

def episode(episode_id, family, split, suffix):
    return {
        "schema_version": "sre.grpo.episode/v1", "episode_id": episode_id,
        "fault_family": family, "split": split, "alert": f"Pod diagnostic alert {suffix}",
        "observations": [{"evidence_id": "ev-during", "tool": "kubernetes.get_pods",
                          "text": f"Pod {suffix} is in CrashLoopBackOff after exit 42"}],
        "oracle": {"answerable": True, "root_cause_id": "controlled_crashloop",
                   "required_evidence_ids": ["ev-during"]},
    }

def write_inputs(directory: Path, rows, *, prefix="case"):
    dataset, receipts_file = directory / f"{prefix}-episodes.jsonl", directory / f"{prefix}-receipts.jsonl"
    lines = [(json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
             for row in rows]
    dataset.write_bytes(b"".join(lines))
    receipts, receipt_lines = [], []
    for index, (row, line) in enumerate(zip(rows, lines, strict=True)):
        receipt = {
            "schema_version": "sre.grpo.import-receipt/v1", "case_id": f"{prefix}-case-{index}",
            "episode_id": row["episode_id"],
            "source_sha256": hashlib.sha256(f"source-{prefix}-{index}".encode()).hexdigest(),
            "approval_sha256": hashlib.sha256(f"approval-{prefix}-{index}".encode()).hexdigest(),
            "episode_sha256": hashlib.sha256(line).hexdigest(),
            "source_classification": "oracle-lab-unverified",
            "independent_issuer_verified": False, "live_fault_injection_verified": False,
        }
        receipts.append(receipt)
        receipt_lines.append((json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode())
    receipts_file.write_bytes(b"".join(receipt_lines))
    return dataset, receipts_file, receipts

def build(dataset, receipts_file, output, split):
    return build_dataset_provenance(
        dataset, receipts_file,
        expected_dataset_sha256=hashlib.sha256(dataset.read_bytes()).hexdigest(),
        expected_receipts_sha256=hashlib.sha256(receipts_file.read_bytes()).hexdigest(),
        expected_split=split, output=output,
    )

def test_manifest_binds_multi_episode_dataset_to_each_import_receipt(tmp_path):
    rows = [episode("episode-a", "crashloop-family-a", "train", "a"),
            episode("episode-b", "crashloop-family-b", "train", "b")]
    dataset, receipts_file, receipts = write_inputs(tmp_path, rows)
    output = tmp_path / "provenance.json"
    result = build(dataset, receipts_file, output, "train")
    manifest = json.loads(output.read_text(encoding="utf-8"))
    assert result["schema_version"] == "sre.grpo.dataset-provenance-receipt/v1"
    assert result["episode_count"] == 2 and result["split"] == "train"
    assert result["manifest_sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
    assert manifest["schema_version"] == "sre.grpo.dataset-provenance/v1"
    assert manifest["dataset_sha256"] == hashlib.sha256(dataset.read_bytes()).hexdigest()
    assert manifest["receipt_ledger_sha256"] == hashlib.sha256(receipts_file.read_bytes()).hexdigest()
    assert [x["episode_id"] for x in manifest["episodes"]] == ["episode-a", "episode-b"]
    assert [x["source_sha256"] for x in manifest["episodes"]] == [x["source_sha256"] for x in receipts]
    assert [x["approval_sha256"] for x in manifest["episodes"]] == [x["approval_sha256"] for x in receipts]
    assert all(x["source_classification"] == "oracle-lab-unverified" for x in manifest["episodes"])
    for flag in ("source_authenticated", "independent_issuer_verified", "live_fault_injection_verified",
                 "training_admission_authorized", "production_eligible"):
        assert manifest[flag] is False

def test_manifest_rejects_episode_receipt_digest_mismatch(tmp_path):
    dataset, receipts_file, receipts = write_inputs(tmp_path, [episode("episode-a", "family-a", "train", "a")])
    receipts[0]["episode_sha256"] = "0" * 64
    receipts_file.write_text(json.dumps(receipts[0], sort_keys=True) + "\n")
    with pytest.raises(ValueError, match="episode_sha256"):
        build(dataset, receipts_file, tmp_path / "provenance.json", "train")

@pytest.mark.parametrize("mutation,problem", [
    (lambda r: r.update(independent_issuer_verified=True), "attestation"),
    (lambda r: r.update(live_fault_injection_verified=True), "attestation"),
    (lambda r: r.update(source_classification="production-verified"), "source_classification"),
    (lambda r: r.update(source_sha256="bad"), "source_sha256"),
    (lambda r: r.update(approval_sha256="bad"), "approval_sha256"),
])
def test_manifest_rejects_untrusted_or_malformed_receipt_claims(tmp_path, mutation, problem):
    dataset, receipt_file, receipts = write_inputs(tmp_path, [episode("episode-a", "family-a", "train", "a")])
    mutation(receipts[0])
    receipt_file.write_text(json.dumps(receipts[0], sort_keys=True) + "\n")
    with pytest.raises(ValueError, match=problem):
        build(dataset, receipt_file, tmp_path / "provenance.json", "train")

def test_manifest_requires_exact_one_to_one_receipt_mapping(tmp_path):
    dataset, receipt_file, receipts = write_inputs(tmp_path, [
        episode("episode-a", "family-a", "train", "a"), episode("episode-b", "family-b", "train", "b")])
    output = tmp_path / "provenance.json"
    receipt_file.write_text(json.dumps(receipts[0], sort_keys=True) + "\n")
    with pytest.raises(ValueError, match="count"):
        build(dataset, receipt_file, output, "train")
    receipt_file.write_text(json.dumps(receipts[0], sort_keys=True) + "\n" +
                            json.dumps(receipts[0], sort_keys=True) + "\n")
    with pytest.raises(ValueError, match="duplicate"):
        build(dataset, receipt_file, output, "train")

def test_manifest_rejects_mixed_or_wrong_dataset_split(tmp_path):
    dataset, receipt_file, _ = write_inputs(tmp_path, [
        episode("episode-a", "family-a", "train", "a"),
        episode("episode-b", "family-b", "validation", "b")])
    with pytest.raises(ValueError, match="only train"):
        build(dataset, receipt_file, tmp_path / "provenance.json", "train")

def test_manifest_rejects_unpinned_inputs_and_duplicate_json_keys(tmp_path):
    dataset, receipt_file, _ = write_inputs(tmp_path, [episode("episode-a", "family-a", "train", "a")])
    output = tmp_path / "provenance.json"
    with pytest.raises(ValueError, match="dataset SHA-256"):
        build_dataset_provenance(dataset, receipt_file, expected_dataset_sha256="0" * 64,
            expected_receipts_sha256=hashlib.sha256(receipt_file.read_bytes()).hexdigest(),
            expected_split="train", output=output)
    receipt_file.write_text('{"case_id":"a","case_id":"b"}\n')
    with pytest.raises(ValueError, match="duplicate"):
        build(dataset, receipt_file, output, "train")

def test_manifest_rejects_symlink_inputs_and_never_overwrites(tmp_path):
    dataset, receipt_file, _ = write_inputs(tmp_path, [episode("episode-a", "family-a", "train", "a")])
    link = tmp_path / "dataset-link.jsonl"
    link.symlink_to(dataset)
    with pytest.raises(ValueError, match="non-symlink"):
        build(link, receipt_file, tmp_path / "provenance.json", "train")
    output = tmp_path / "existing.json"
    output.write_bytes(b"existing approved manifest")
    with pytest.raises(FileExistsError):
        build(dataset, receipt_file, output, "train")
    assert output.read_bytes() == b"existing approved manifest"

def test_train_and_holdout_manifests_remain_compatible_with_separation_audit(tmp_path):
    train, train_receipts, _ = write_inputs(tmp_path, [
        episode("train-a", "train-family-a", "train", "train-a"),
        episode("train-b", "train-family-b", "train", "train-b")], prefix="train")
    holdout, holdout_receipts, _ = write_inputs(tmp_path, [
        episode("test-a", "holdout-family-a", "test", "test-a")], prefix="test")
    train_manifest, test_manifest = tmp_path / "train-provenance.json", tmp_path / "test-provenance.json"
    build(train, train_receipts, train_manifest, "train")
    build(holdout, holdout_receipts, test_manifest, "test")
    report = audit_dataset_separation(train, holdout,
        expected_training_sha256=hashlib.sha256(train.read_bytes()).hexdigest(),
        expected_holdout_sha256=hashlib.sha256(holdout.read_bytes()).hexdigest(), holdout_split="test")
    assert report["status"] == "STRUCTURALLY_SEPARATED"
    assert json.loads(train_manifest.read_text())["episode_count"] == 2
    assert json.loads(test_manifest.read_text())["episode_count"] == 1

def test_manifest_rejects_unknown_receipt_fields(tmp_path):
    dataset, receipt_file, receipts = write_inputs(tmp_path, [episode("episode-a", "family-a", "train", "a")])
    receipts[0]["oracle_label_approved"] = True
    receipt_file.write_text(json.dumps(receipts[0], sort_keys=True) + "\n")
    with pytest.raises(ValueError, match="fields"):
        build(dataset, receipt_file, tmp_path / "provenance.json", "train")

def test_cli_emits_manifest_receipt_for_exact_pinned_inputs(tmp_path):
    dataset, receipts_file, _ = write_inputs(
        tmp_path, [episode("cli-episode", "cli-family", "train", "cli")]
    )
    output = tmp_path / "cli-provenance.json"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    command = [
        sys.executable, str(ROOT / "scripts/build_grpo_dataset_provenance.py"),
        "--dataset", str(dataset), "--receipts", str(receipts_file),
        "--expected-dataset-sha256", hashlib.sha256(dataset.read_bytes()).hexdigest(),
        "--expected-receipts-sha256", hashlib.sha256(receipts_file.read_bytes()).hexdigest(),
        "--split", "train", "--output", str(output),
    ]
    result = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    receipt = json.loads(result.stdout)
    assert receipt["episode_count"] == 1
    assert receipt["manifest_sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()

def test_verifier_recomputes_exact_manifest_against_pinned_inputs(tmp_path):
    from agentic_aiops.grpo_dataset_provenance import verify_dataset_provenance

    dataset, receipts_file, _ = write_inputs(
        tmp_path, [episode("verify-episode", "verify-family", "validation", "verify")]
    )
    manifest_file = tmp_path / "validation.provenance.json"
    build(dataset, receipts_file, manifest_file, "validation")
    result = verify_dataset_provenance(
        manifest_file, dataset, receipts_file,
        expected_manifest_sha256=hashlib.sha256(manifest_file.read_bytes()).hexdigest(),
        expected_dataset_sha256=hashlib.sha256(dataset.read_bytes()).hexdigest(),
        expected_receipts_sha256=hashlib.sha256(receipts_file.read_bytes()).hexdigest(),
        expected_split="validation",
    )
    assert result["status"] == "CONTENT_MATCH"
    assert result["episode_count"] == 1
    assert result["source_authenticated"] is False
    assert result["training_admission_authorized"] is False


def test_verifier_rejects_repinned_manifest_content_change(tmp_path):
    from agentic_aiops.grpo_dataset_provenance import verify_dataset_provenance

    dataset, receipts_file, _ = write_inputs(
        tmp_path, [episode("verify-episode", "verify-family", "train", "verify")]
    )
    manifest_file = tmp_path / "provenance.json"
    build(dataset, receipts_file, manifest_file, "train")
    changed = json.loads(manifest_file.read_text())
    changed["training_admission_authorized"] = True
    manifest_file.write_text(json.dumps(changed, sort_keys=True, separators=(",", ":")) + "\n")
    with pytest.raises(ValueError, match="content mismatch"):
        verify_dataset_provenance(
            manifest_file, dataset, receipts_file,
            expected_manifest_sha256=hashlib.sha256(manifest_file.read_bytes()).hexdigest(),
            expected_dataset_sha256=hashlib.sha256(dataset.read_bytes()).hexdigest(),
            expected_receipts_sha256=hashlib.sha256(receipts_file.read_bytes()).hexdigest(),
            expected_split="train",
        )


def test_verifier_rejects_wrong_manifest_pin_and_symlink(tmp_path):
    from agentic_aiops.grpo_dataset_provenance import verify_dataset_provenance

    dataset, receipts_file, _ = write_inputs(
        tmp_path, [episode("verify-episode", "verify-family", "train", "verify")]
    )
    manifest_file = tmp_path / "provenance.json"
    build(dataset, receipts_file, manifest_file, "train")
    kwargs = {
        "expected_dataset_sha256": hashlib.sha256(dataset.read_bytes()).hexdigest(),
        "expected_receipts_sha256": hashlib.sha256(receipts_file.read_bytes()).hexdigest(),
        "expected_split": "train",
    }
    with pytest.raises(ValueError, match="manifest SHA-256"):
        verify_dataset_provenance(
            manifest_file, dataset, receipts_file,
            expected_manifest_sha256="0" * 64, **kwargs,
        )
    link = tmp_path / "provenance-link.json"
    link.symlink_to(manifest_file)
    with pytest.raises(ValueError, match="non-symlink"):
        verify_dataset_provenance(
            link, dataset, receipts_file,
            expected_manifest_sha256=hashlib.sha256(manifest_file.read_bytes()).hexdigest(),
            **kwargs,
        )

def test_verifier_is_read_only_and_does_not_publish_a_rebuilt_manifest(tmp_path, monkeypatch):
    from agentic_aiops import grpo_dataset_provenance as provenance_module

    dataset, receipts_file, _ = write_inputs(
        tmp_path, [episode("verify-readonly", "readonly-family", "train", "readonly")]
    )
    manifest_file = tmp_path / "provenance.json"
    build(dataset, receipts_file, manifest_file, "train")
    def forbidden_publish(*_args, **_kwargs):
        pytest.fail("verification must not write temporary or final artifacts")
    monkeypatch.setattr(provenance_module, "_publish_create_only", forbidden_publish)
    result = provenance_module.verify_dataset_provenance(
        manifest_file, dataset, receipts_file,
        expected_manifest_sha256=hashlib.sha256(manifest_file.read_bytes()).hexdigest(),
        expected_dataset_sha256=hashlib.sha256(dataset.read_bytes()).hexdigest(),
        expected_receipts_sha256=hashlib.sha256(receipts_file.read_bytes()).hexdigest(),
        expected_split="train",
    )
    assert result["status"] == "CONTENT_MATCH"


def test_verify_cli_reports_content_match(tmp_path):
    dataset, receipts_file, _ = write_inputs(
        tmp_path, [episode("cli-verify", "cli-verify-family", "test", "cli-verify")]
    )
    manifest_file = tmp_path / "cli-verify.provenance.json"
    build(dataset, receipts_file, manifest_file, "test")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    command = [
        sys.executable, str(ROOT / "scripts/verify_grpo_dataset_provenance.py"),
        "--manifest", str(manifest_file), "--dataset", str(dataset),
        "--receipts", str(receipts_file),
        "--expected-manifest-sha256", hashlib.sha256(manifest_file.read_bytes()).hexdigest(),
        "--expected-dataset-sha256", hashlib.sha256(dataset.read_bytes()).hexdigest(),
        "--expected-receipts-sha256", hashlib.sha256(receipts_file.read_bytes()).hexdigest(),
        "--split", "test",
    ]
    result = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["status"] == "CONTENT_MATCH"
