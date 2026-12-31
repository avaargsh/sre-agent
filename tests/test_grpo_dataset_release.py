"""Three-way GRPO dataset release gate and Oracle→Importer integration tests."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentic_aiops.grpo_dataset_provenance import build_dataset_provenance
from agentic_aiops.grpo_dataset_release import (
    build_dataset_release,
    verify_dataset_release,
)

_SPLITS = ("train", "validation", "test")
ROOT = Path(__file__).resolve().parents[1]
_FILES = {
    "admin-before.json", "observer.json", "probe.txt",
    "admin-after.json", "events.json", "report.json",
}


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _json_line(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def episode(episode_id: str, family: str, split: str, observations: list[str] | None = None) -> dict:
    texts = observations or [f"{split} evidence for {episode_id}"]
    return {
        "schema_version": "sre.grpo.episode/v1",
        "episode_id": episode_id,
        "fault_family": family,
        "split": split,
        "alert": f"Pod diagnostic alert {episode_id}",
        "observations": [
            {"evidence_id": f"ev-{index}", "tool": "kubernetes.get_pods", "text": text}
            for index, text in enumerate(texts)
        ],
        "oracle": {
            "answerable": True,
            "root_cause_id": "controlled_crashloop",
            "required_evidence_ids": ["ev-0"],
        },
    }


def make_bundle(tmp_path: Path, rows_by_split: dict[str, list[dict]] | None = None) -> dict:
    rows_by_split = rows_by_split or {
        "train": [episode("train-1", "family-train", "train")],
        "validation": [episode("validation-1", "family-validation", "validation")],
        "test": [episode("test-1", "family-test", "test")],
    }
    datasets: dict[str, dict[str, Path]] = {}
    pins: dict[str, dict[str, str]] = {}
    for split in _SPLITS:
        rows = rows_by_split[split]
        lines = [_json_line(row) for row in rows]
        dataset = tmp_path / f"{split}.jsonl"
        dataset.write_bytes(b"".join(lines))

        receipt_lines = []
        for index, (row, line) in enumerate(zip(rows, lines, strict=True)):
            receipt = {
                "schema_version": "sre.grpo.import-receipt/v1",
                "case_id": f"{split}-case-{index}",
                "episode_id": row["episode_id"],
                "source_sha256": _sha(f"{split}-source-{index}".encode()),
                "approval_sha256": _sha(f"{split}-approval-{index}".encode()),
                "episode_sha256": _sha(line),
                "source_classification": "oracle-lab-unverified",
                "independent_issuer_verified": False,
                "live_fault_injection_verified": False,
            }
            receipt_lines.append(_json_line(receipt))
        receipts = tmp_path / f"{split}-receipts.jsonl"
        receipts.write_bytes(b"".join(receipt_lines))

        manifest = tmp_path / f"{split}-provenance.json"
        build_dataset_provenance(
            dataset, receipts,
            expected_dataset_sha256=_sha(dataset.read_bytes()),
            expected_receipts_sha256=_sha(receipts.read_bytes()),
            expected_split=split,
            output=manifest,
        )
        datasets[split] = {"dataset": dataset, "receipts": receipts, "manifest": manifest}
        pins[split] = {
            "dataset": _sha(dataset.read_bytes()),
            "receipts": _sha(receipts.read_bytes()),
            "manifest": _sha(manifest.read_bytes()),
        }
    return {"datasets": datasets, "pins": pins}


def test_release_gate_checks_three_manifests_and_keeps_training_on_hold(tmp_path):
    bundle = make_bundle(tmp_path)
    output = tmp_path / "unified-release.json"

    result = build_dataset_release(bundle["datasets"], bundle["pins"], output=output)
    receipt = json.loads(output.read_text(encoding="utf-8"))

    assert result["status"] == "STRUCTURAL_ACCEPTANCE_PENDING_INDEPENDENT_APPROVAL"
    assert result["release_receipt_sha256"] == _sha(output.read_bytes())
    assert receipt["schema_version"] == "sre.grpo.dataset-release-receipt/v1"
    assert set(receipt["datasets"]) == set(_SPLITS)
    assert all(receipt["datasets"][split]["episode_count"] == 1 for split in _SPLITS)
    assert receipt["cross_split_audit"]["status"] == "THREE_WAY_STRUCTURALLY_SEPARATED"
    assert set(receipt["cross_split_audit"]["pairwise"]) == {
        "train__validation", "train__test", "validation__test"
    }
    assert receipt["approval"]["train_episode_count"] == 1
    assert receipt["approval"]["approval_sha256_bound_count"] == 1
    assert receipt["approval"]["issuer_identity_authenticated"] is False
    assert receipt["training_admission_authorized"] is False
    assert receipt["production_eligible"] is False


@pytest.mark.parametrize("pair", [
    ("train", "validation"), ("train", "test"), ("validation", "test"),
])
@pytest.mark.parametrize("collision", ["episode_id", "fault_family", "evidence"])
def test_release_gate_rejects_each_cross_split_leakage_class(tmp_path, pair, collision):
    rows = {
        "train": [episode("train-1", "family-train", "train", ["train-only"])],
        "validation": [episode("validation-1", "family-validation", "validation", ["validation-only"])],
        "test": [episode("test-1", "family-test", "test", ["test-only"])],
    }
    left = rows[pair[0]][0]
    right = rows[pair[1]][0]
    if collision == "episode_id":
        right["episode_id"] = left["episode_id"]
    elif collision == "fault_family":
        right["fault_family"] = left["fault_family"]
    else:
        right["observations"][0]["text"] = left["observations"][0]["text"]
    bundle = make_bundle(tmp_path, rows)
    with pytest.raises(ValueError, match="leakage"):
        build_dataset_release(bundle["datasets"], bundle["pins"], output=tmp_path / "release.json")
    assert not (tmp_path / "release.json").exists()


def test_release_gate_detects_partial_observation_overlap_not_only_identical_sets(tmp_path):
    bundle = make_bundle(tmp_path, {
        "train": [episode("train-1", "family-train", "train", ["shared evidence", "train-only evidence"])],
        "validation": [episode("validation-1", "family-validation", "validation",
                               ["shared evidence", "validation-only evidence"])],
        "test": [episode("test-1", "family-test", "test", ["test-only evidence"])],
    })
    with pytest.raises(ValueError, match="evidence-content leakage"):
        build_dataset_release(bundle["datasets"], bundle["pins"], output=tmp_path / "release.json")


@pytest.mark.parametrize("split", _SPLITS)
def test_release_gate_requires_independent_pins_for_each_manifest(tmp_path, split):
    bundle = make_bundle(tmp_path)
    bundle["pins"][split]["manifest"] = "0" * 64
    with pytest.raises(ValueError, match="manifest SHA-256"):
        build_dataset_release(bundle["datasets"], bundle["pins"], output=tmp_path / "release.json")
    assert not (tmp_path / "release.json").exists()


def test_release_receipt_can_be_replayed_read_only_and_repinning_tamper_does_not_help(tmp_path):
    bundle = make_bundle(tmp_path)
    output = tmp_path / "unified-release.json"
    build_dataset_release(bundle["datasets"], bundle["pins"], output=output)
    before = {path: path.read_bytes() for split in _SPLITS for path in bundle["datasets"][split].values()}
    verified = verify_dataset_release(
        output, bundle["datasets"], bundle["pins"],
        expected_release_receipt_sha256=_sha(output.read_bytes()),
    )
    assert verified["status"] == "CONTENT_MATCH"
    assert {path: path.read_bytes() for path in before} == before

    changed = json.loads(output.read_text(encoding="utf-8"))
    changed["training_admission_authorized"] = True
    output.write_bytes(_json_line(changed))
    with pytest.raises(ValueError, match="content mismatch"):
        verify_dataset_release(
            output, bundle["datasets"], bundle["pins"],
            expected_release_receipt_sha256=_sha(output.read_bytes()),
        )


def test_release_builder_never_overwrites_existing_receipt(tmp_path):
    bundle = make_bundle(tmp_path)
    output = tmp_path / "existing-release.json"
    output.write_bytes(b"previous release receipt")
    with pytest.raises(FileExistsError):
        build_dataset_release(bundle["datasets"], bundle["pins"], output=output)
    assert output.read_bytes() == b"previous release receipt"


def _oracle_receipt(seed: int) -> dict:
    def phase(name: str, restart: int, app_id: str, backoffs: list[str], offset: int) -> dict:
        return {
            "resource_version": str(1000 + seed * 10 + offset),
            "spec_sha256": _sha(f"pod-spec-{seed}".encode()),
            "app_restart_count": restart,
            "app_container_id": app_id,
            "witness_container_id": f"containerd://witness-{seed}",
            "backoff_event_uids": backoffs,
            "sha256": {
                filename: _sha(f"{seed}:{name}:{filename}".encode())
                for filename in _FILES
            },
        }
    return {
        "schema_version": "sre.crashloop-lab/v1",
        "git_sha": f"{seed:040x}",
        "target": {
            "Namespace": "sre-crashloop-lab",
            "Name": "recoverable-crash",
            "UID": f"pod-uid-{seed}",
        },
        "observations": {
            "before": phase("before", 0, f"containerd://app-before-{seed}", [], 1),
            "during": phase("during", 1, "", [f"event-backoff-{seed}"], 2),
            "after": phase("after", 2, f"containerd://app-after-{seed}",
                           [f"event-backoff-{seed}"], 3),
        },
        "verdict": "MATCHED_CONTROLLED_CRASHLOOP_RECOVERY",
        "native_reports_replayed": True,
        "source_authenticated": False,
        "live_execution_authenticated": False,
        "production_eligible": False,
        "execution_authorized": False,
    }


def _import_real_oracle_episode(tmp_path: Path, split: str, seed: int) -> tuple[bytes, dict]:
    from agentic_aiops.grpo_import import import_scenario_episode
    from agentic_aiops.oracle_receipt import package_crashloop_receipt

    source_receipt = tmp_path / f"{split}-oracle-receipt.json"
    source_receipt.write_bytes(_json_line(_oracle_receipt(seed)))
    scenario = tmp_path / f"{split}-source-scenario.json"
    package_crashloop_receipt(
        source_receipt, case_id=f"oracle-case-{split}", output=scenario,
    )
    scenario_sha = _sha(scenario.read_bytes())
    approval = {
        "schema_version": "sre.grpo.import-approval/v1",
        "case_id": f"oracle-case-{split}",
        "episode_id": f"oracle-episode-{split}",
        "fault_family": f"oracle-family-{split}",
        "split": split,
        "source_sha256": scenario_sha,
        "evidence_tools": {
            "ev-before": "kubernetes.get_pods",
            "ev-during": "kubernetes.get_pods",
            "ev-after": "kubernetes.get_pods",
        },
        "oracle": {
            "answerable": True,
            "root_cause_id": "controlled_crashloop",
            "required_evidence_ids": ["ev-during"],
        },
    }
    approval_file = tmp_path / f"{split}-approval.json"
    approval_file.write_bytes(_json_line(approval))
    approval_sha = _sha(approval_file.read_bytes())
    episode_file = tmp_path / f"{split}-imported-episode.jsonl"

    if split == "train":
        missing_output = tmp_path / "unapproved-train.jsonl"
        with pytest.raises(OSError):
            import_scenario_episode(
                scenario, tmp_path / "missing-approval.json",
                expected_approval_sha256="0" * 64, output=missing_output,
            )
        assert not missing_output.exists()
        wrong_pin_output = tmp_path / "wrong-pin-train.jsonl"
        with pytest.raises(ValueError, match="approval_sha256 mismatch"):
            import_scenario_episode(
                scenario, approval_file, expected_approval_sha256="0" * 64,
                output=wrong_pin_output,
            )
        assert not wrong_pin_output.exists()

    receipt = import_scenario_episode(
        scenario, approval_file, expected_approval_sha256=approval_sha,
        output=episode_file,
    )
    assert receipt["approval_sha256"] == approval_sha
    assert receipt["independent_issuer_verified"] is False
    assert receipt["live_fault_injection_verified"] is False
    return episode_file.read_bytes(), receipt


def test_oracle_receipt_flows_through_real_importer_into_three_way_release_gate(tmp_path):
    imported = {
        split: _import_real_oracle_episode(tmp_path, split, seed)
        for seed, split in enumerate(_SPLITS, start=1)
    }
    datasets: dict[str, dict[str, Path]] = {}
    pins: dict[str, dict[str, str]] = {}
    for split in _SPLITS:
        episode_bytes, import_receipt = imported[split]
        dataset = tmp_path / f"real-{split}.jsonl"
        dataset.write_bytes(episode_bytes)
        receipts = tmp_path / f"real-{split}-receipts.jsonl"
        receipts.write_bytes(_json_line(import_receipt))
        manifest = tmp_path / f"real-{split}-provenance.json"
        build_dataset_provenance(
            dataset, receipts,
            expected_dataset_sha256=_sha(dataset.read_bytes()),
            expected_receipts_sha256=_sha(receipts.read_bytes()),
            expected_split=split,
            output=manifest,
        )
        datasets[split] = {"dataset": dataset, "receipts": receipts, "manifest": manifest}
        pins[split] = {
            "dataset": _sha(dataset.read_bytes()),
            "receipts": _sha(receipts.read_bytes()),
            "manifest": _sha(manifest.read_bytes()),
        }

    release = tmp_path / "real-unified-release.json"
    result = build_dataset_release(datasets, pins, output=release)
    receipt = json.loads(release.read_text(encoding="utf-8"))

    assert result["status"] == "STRUCTURAL_ACCEPTANCE_PENDING_INDEPENDENT_APPROVAL"
    assert receipt["datasets"]["train"]["episode_count"] == 1
    assert receipt["datasets"]["validation"]["episode_count"] == 1
    assert receipt["datasets"]["test"]["episode_count"] == 1
    assert receipt["approval"]["approval_sha256_bound_count"] == 1
    assert receipt["training_admission_authorized"] is False
    assert receipt["source_authenticated"] is False
    assert receipt["live_fault_injection_verified"] is False


def test_release_gate_rejects_reused_manifest_path(tmp_path):
    bundle = make_bundle(tmp_path)
    bundle["datasets"]["validation"]["manifest"] = bundle["datasets"]["train"]["manifest"]
    with pytest.raises(ValueError, match="paths must be distinct"):
        build_dataset_release(bundle["datasets"], bundle["pins"], output=tmp_path / "release.json")


def test_build_and_verify_cli_smoke(tmp_path):
    bundle = make_bundle(tmp_path)
    output = tmp_path / "cli-release.json"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    common = []
    for split in _SPLITS:
        for artifact in ("dataset", "receipts", "manifest"):
            common.extend([f"--{split}-{artifact}", str(bundle["datasets"][split][artifact])])
            common.extend([
                f"--expected-{split}-{artifact}-sha256",
                bundle["pins"][split][artifact],
            ])
    built = subprocess.run(
        [sys.executable, str(ROOT / "scripts/build_grpo_dataset_release.py"),
         *common, "--output", str(output)],
        cwd=ROOT, env=env, text=True, capture_output=True,
    )
    assert built.returncode == 0, built.stderr
    assert json.loads(built.stdout)["status"] == "STRUCTURAL_ACCEPTANCE_PENDING_INDEPENDENT_APPROVAL"

    verified = subprocess.run(
        [sys.executable, str(ROOT / "scripts/verify_grpo_dataset_release.py"),
         *common, "--release-receipt", str(output),
         "--expected-release-receipt-sha256", _sha(output.read_bytes())],
        cwd=ROOT, env=env, text=True, capture_output=True,
    )
    assert verified.returncode == 0, verified.stderr
    assert json.loads(verified.stdout)["status"] == "CONTENT_MATCH"


def test_release_gate_reads_each_of_nine_inputs_once_from_one_snapshot(tmp_path, monkeypatch):
    """Manifest verification and split audit must consume identical opened bytes."""
    bundle = make_bundle(tmp_path)
    output = tmp_path / "snapshot-release.json"
    input_paths = {
        path
        for artifacts in bundle["datasets"].values()
        for path in artifacts.values()
    }
    real_open = os.open
    counts: dict[Path, int] = {}

    def counted_open(path, flags, *args, **kwargs):
        candidate = Path(path)
        if candidate in input_paths:
            counts[candidate] = counts.get(candidate, 0) + 1
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", counted_open)
    result = build_dataset_release(bundle["datasets"], bundle["pins"], output=output)

    assert result["status"] == "STRUCTURAL_ACCEPTANCE_PENDING_INDEPENDENT_APPROVAL"
    assert counts == {path: 1 for path in input_paths}


def test_release_gate_rejects_input_path_replaced_after_open(tmp_path, monkeypatch):
    """A pathname swap after open must not mix old provenance with new audit bytes."""
    bundle = make_bundle(tmp_path)
    dataset = bundle["datasets"]["train"]["dataset"]
    original_open = os.open
    replaced = []

    def open_then_replace(path, flags, *args, **kwargs):
        descriptor = original_open(path, flags, *args, **kwargs)
        if Path(path) == dataset and not replaced:
            replacement = tmp_path / "replacement.jsonl"
            replacement.write_bytes(dataset.read_bytes() + b" ")
            dataset.unlink()
            replacement.rename(dataset)
            replaced.append(True)
        return descriptor

    monkeypatch.setattr(os, "open", open_then_replace)
    output = tmp_path / "must-not-publish.json"
    with pytest.raises(ValueError, match="path changed while being read"):
        build_dataset_release(bundle["datasets"], bundle["pins"], output=output)
    assert replaced == [True]
    assert not output.exists()
