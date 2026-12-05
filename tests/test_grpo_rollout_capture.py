"""Qwen3 offline rollout capture contract; fake model used only in CPU tests."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from agentic_aiops.grpo_rollout_capture import capture_rollout_groups


ROOT = Path(__file__).resolve().parents[1]
REV = "a" * 40


def episode(eid="oom-01", *, split="train", family="memory-oom"):
    return {
        "schema_version": "sre.grpo.episode/v1", "episode_id": eid,
        "fault_family": family, "split": split,
        "alert": "Pod restart count rising",
        "observations": [
            {"evidence_id": "e1", "tool": "kubernetes.get_pods",
             "text": "Container termination OOMKilled"},
        ],
        "oracle": {
            "answerable": True, "root_cause_id": "oom_killed",
            "required_evidence_ids": ["e1"],
        },
    }


def dataset_file(tmp_path):
    path = tmp_path / "dataset.jsonl"
    rows = [episode(), episode("heldout", split="test", family="dns-outage")]
    rows[1]["alert"] = "DNS failure"
    rows[1]["observations"][0]["text"] = "DNS NXDOMAIN"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows),
                    encoding="utf-8")
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


class ToyTokenizer:
    def apply_chat_template(self, messages, **kwargs):
        assert kwargs["enable_thinking"] is False
        assert kwargs["add_generation_prompt"] is True
        return "[chat] " + messages[0]["content"] + "\n[assistant]"

    def __call__(self, text, **kwargs):
        assert kwargs.get("add_special_tokens") is False
        return {"input_ids": text.split()}


def capture(tmp_path, sampler, *, digest=None, revision=REV, size=4,
            out=None, manifest=None, admission=None):
    data, pinned = dataset_file(tmp_path)
    return capture_rollout_groups(
        data,
        expected_dataset_sha256=pinned if digest is None else digest,
        output=out or tmp_path / "out.jsonl",
        manifest=manifest or tmp_path / "capture-manifest.json",
        tokenizer=ToyTokenizer(),
        sampler=sampler,
        model="Qwen/Qwen3-0.6B",
        model_revision=revision,
        group_size=size,
        seed=101,
        max_new_tokens=192,
        training_admission=admission,
    )


def test_exact_train_group_raw_output_and_model_revision_manifest(tmp_path):
    calls = []

    def sampler(prompt, seed):
        calls.append((prompt, seed))
        return '{"root_cause_id":"unknown","evidence_ids":[],"stop_reason":"insufficient_evidence"}'

    report = capture(tmp_path, sampler)
    assert [seed for _, seed in calls] == [101, 102, 103, 104]
    assert all("oom_killed" not in prompt for prompt, _ in calls)
    assert all("required_evidence_ids" not in prompt for prompt, _ in calls)
    assert all("heldout" not in prompt for prompt, _ in calls)
    raw = (tmp_path / "out.jsonl").read_bytes()
    row, = [json.loads(line) for line in raw.decode().splitlines()]
    assert set(row) == {"episode_id", "completions"}
    assert row["episode_id"] == "oom-01"
    assert len(row["completions"]) == 4
    assert report["rollouts_sha256"] == hashlib.sha256(raw).hexdigest()
    assert report["model_revision"] == REV
    assert report["model_runtime_independently_verified"] is False
    assert report["training_admission_authorized"] is False
    assert report["source_classification"] == "unverified-model-capture"
    assert report["prompt_sha256"] != report["rollouts_sha256"]
    assert json.loads((tmp_path / "capture-manifest.json").read_text()) == report


def test_bad_dataset_digest_aborts_before_model_call_and_no_outputs(tmp_path):
    calls = []
    with pytest.raises(ValueError, match="dataset_sha256"):
        capture(tmp_path, lambda p, s: calls.append(s), digest="0" * 64)
    assert not calls
    assert not (tmp_path / "out.jsonl").exists()
    assert not (tmp_path / "capture-manifest.json").exists()


@pytest.mark.parametrize("revision", ["main", "deadbeef", "A" * 40, "../local", ""])
def test_unpinned_revision_rejected_before_sampling(tmp_path, revision):
    with pytest.raises(ValueError, match="model_revision"):
        capture(tmp_path, lambda p, s: pytest.fail("model called"), revision=revision)


def test_missing_or_incomplete_group_does_not_publish_partial_file(tmp_path):
    count = 0

    def broken(prompt, seed):
        nonlocal count
        count += 1
        return None if count == 3 else "{}"

    with pytest.raises(ValueError, match="completion"):
        capture(tmp_path, broken)
    assert not (tmp_path / "out.jsonl").exists()
    assert not (tmp_path / "capture-manifest.json").exists()


def test_invalid_completion_rejected_but_original_newlines_preserved(tmp_path):
    with pytest.raises(ValueError, match="completion"):
        capture(tmp_path, lambda p, seed: "x" * 9000)
    # The model may output malformed or pretty-printed JSON. Keep the exact
    # decoded content for independent scoring instead of cherry-picking.
    capture(tmp_path, lambda p, seed: "{\\n invalid JSON \\n}")
    row = json.loads((tmp_path / "out.jsonl").read_text())
    assert row["completions"] == ["{\\n invalid JSON \\n}"] * 4


def test_output_and_manifest_are_create_only_and_no_overwrite(tmp_path):
    target = tmp_path / "out.jsonl"
    target.write_text("protected", encoding="utf-8")
    with pytest.raises(FileExistsError):
        capture(tmp_path, lambda p, s: "{}", out=target)
    assert target.read_text() == "protected"
    target.unlink()
    m = tmp_path / "capture-manifest.json"
    m.write_text("protected", encoding="utf-8")
    with pytest.raises(FileExistsError):
        capture(tmp_path, lambda p, s: "{}", manifest=m)
    assert m.read_text() == "protected"
    assert not target.exists()


def test_bounds_and_generation_settings_fail_before_sampling(tmp_path):
    with pytest.raises(ValueError, match="group_size"):
        capture(tmp_path, lambda p, s: pytest.fail("model called"), size=1)
    with pytest.raises(ValueError, match="group_size"):
        capture(tmp_path, lambda p, s: pytest.fail("model called"), size=65)


def test_cli_never_loads_model_without_explicit_lab_flag_or_revision(tmp_path):
    dataset, sha = dataset_file(tmp_path)
    script = ROOT / "scripts/sample_sre_grpo.py"
    args = [
        sys.executable, str(script),
        "--execute", "--dataset", str(dataset),
        "--expected-dataset-sha256", sha,
        "--release-receipt", str(tmp_path / "release.json"),
        "--expected-release-receipt-sha256", "0" * 64,
        "--approval", str(tmp_path / "approval.json"),
        "--expected-approval-sha256", "0" * 64,
        "--keyring", str(tmp_path / "keyring.json"),
        "--expected-keyring-sha256", "0" * 64,
        "--model", "Qwen/Qwen3-0.6B",
        "--revision", REV,
        "--output", str(tmp_path / "capture.jsonl"),
        "--manifest", str(tmp_path / "capture.json"),
    ]
    rejected = subprocess.run(args, capture_output=True, text=True, cwd=ROOT)
    assert rejected.returncode != 0
    assert "--lab-only" in rejected.stderr
    assert not (tmp_path / "capture.jsonl").exists()
    missing_revision = subprocess.run(
        [*args[:], "--lab-only", "--revision", "main"],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert missing_revision.returncode != 0
    assert "revision" in missing_revision.stderr.lower()


def test_capture_parses_exactly_the_bytes_that_pass_the_external_hash(
    tmp_path, monkeypatch
):
    """Data changes between verification and parsing must not be usable."""
    import os
    from agentic_aiops.grpo_rollout_capture import validate_capture_inputs

    dataset, pinned = dataset_file(tmp_path)
    original_open = os.open
    reads = []

    def spy_open(path, flags, *args, **kwargs):
        if Path(path) == dataset:
            reads.append(1)
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)
    selected, digest = validate_capture_inputs(
        dataset, expected_dataset_sha256=pinned,
        model="Qwen/Qwen3-0.6B", model_revision=REV,
        group_size=4, seed=42, max_new_tokens=192,
    )
    assert len(selected) == 1
    assert digest == pinned
    assert len(reads) == 1, "untrusted dataset must be opened once for digest and parsing"


def test_capture_does_not_publish_a_partial_output_when_write_fails(
    tmp_path, monkeypatch
):
    """Injected filesystem write failure must leave no final output/manifest."""
    from agentic_aiops.grpo_rollout_capture import capture_rollout_groups

    data, pinned = dataset_file(tmp_path)
    output = tmp_path / "out.jsonl"
    manifest = tmp_path / "capture.json"
    import os
    original_fdopen = os.fdopen

    class FailingWriter:
        def __init__(self, wrapped):
            self.wrapped = wrapped

        def __enter__(self):
            self.wrapped.__enter__()
            return self

        def __exit__(self, *args):
            return self.wrapped.__exit__(*args)

        def write(self, value):
            self.wrapped.write(value[:3])
            raise OSError("injected disk full")

    def broken_fdopen(fd, mode="r", *args, **kwargs):
        wrapped = original_fdopen(fd, mode, *args, **kwargs)
        if mode == "wb":
            return FailingWriter(wrapped)
        return wrapped

    monkeypatch.setattr(os, "fdopen", broken_fdopen)
    with pytest.raises(OSError, match="disk full"):
        capture_rollout_groups(
            data, expected_dataset_sha256=pinned, output=output,
            manifest=manifest, tokenizer=ToyTokenizer(),
            sampler=lambda p, s: "not json",
            model="Qwen/Qwen3-0.6B", model_revision=REV,
        )
    assert not output.exists(), "partial rollout was published under final path"
    assert not manifest.exists()


def test_competing_output_created_during_sampling_is_never_overwritten(
    tmp_path
):
    """The publication primitive must be fail-closed against a late writer."""
    dataset, sha = dataset_file(tmp_path)
    output = tmp_path / "out.jsonl"
    manifest = tmp_path / "capture.json"

    def competing_sampler(prompt, seed):
        if not output.exists():
            output.write_bytes(b"independent-writer")
        return "{}"

    with pytest.raises(FileExistsError):
        capture_rollout_groups(
            dataset, expected_dataset_sha256=sha,
            output=output, manifest=manifest,
            tokenizer=ToyTokenizer(), sampler=competing_sampler,
            model="Qwen/Qwen3-0.6B", model_revision=REV,
        )
    assert output.read_bytes() == b"independent-writer"
    assert not manifest.exists()
    assert not list(tmp_path.glob(".sre-grpo-*.stage"))


def test_competing_manifest_created_during_sampling_preserved_on_failure(
    tmp_path
):
    """If the receipt destination races, roll back only our own output."""
    dataset, sha = dataset_file(tmp_path)
    output = tmp_path / "out.jsonl"
    manifest = tmp_path / "capture.json"

    def competing_sampler(prompt, seed):
        if not manifest.exists():
            manifest.write_bytes(b"independent-manifest")
        return "{}"

    with pytest.raises(FileExistsError):
        capture_rollout_groups(
            dataset, expected_dataset_sha256=sha,
            output=output, manifest=manifest,
            tokenizer=ToyTokenizer(), sampler=competing_sampler,
            model="Qwen/Qwen3-0.6B", model_revision=REV,
        )
    assert manifest.read_bytes() == b"independent-manifest"
    # The publisher cannot atomically link two distinct final files. A
    # failed second link leaves an unpaired rollout rather than risking
    # deletion of a concurrent writer after a separate lstat() check.
    assert output.exists()
    assert len(json.loads(output.read_text())["completions"]) == 4
    assert not list(tmp_path.glob(".sre-grpo-*.stage"))

def test_capture_rejects_symlink_dataset_before_sampler(tmp_path):
    data, sha = dataset_file(tmp_path)
    alias = tmp_path / "dataset-link.jsonl"
    alias.symlink_to(data)
    from agentic_aiops.grpo_rollout_capture import validate_capture_inputs
    with pytest.raises((OSError, ValueError)):
        validate_capture_inputs(
            alias, expected_dataset_sha256=sha,
            model="Qwen/Qwen3-0.6B", model_revision=REV,
            group_size=4, seed=42, max_new_tokens=192,
        )


def test_capture_rejects_oversized_dataset_before_sampler(tmp_path):
    data = tmp_path / "huge.jsonl"
    data.write_bytes(b"a" * (4 * 1024 * 1024 + 1))
    from agentic_aiops.grpo_rollout_capture import validate_capture_inputs
    with pytest.raises(ValueError, match="dataset|size|bounded"):
        validate_capture_inputs(
            data, expected_dataset_sha256="a" * 64,
            model="Qwen/Qwen3-0.6B", model_revision=REV,
            group_size=4, seed=42, max_new_tokens=192,
        )


def test_capture_artifacts_have_private_file_mode(tmp_path):
    import stat
    capture(tmp_path, lambda p, s: "{}")
    for name in ("out.jsonl", "capture-manifest.json"):
        artifact = tmp_path / name
        assert stat.S_IMODE(artifact.stat().st_mode) == 0o600
        assert not artifact.is_symlink()

@pytest.mark.skipif(
    not hasattr(__import__("os"), "mkfifo") or not hasattr(__import__("os"), "O_NONBLOCK"),
    reason="requires POSIX nonblocking FIFO",
)
def test_capture_rejects_fifo_dataset_without_blocking(tmp_path):
    import os
    from agentic_aiops.grpo_rollout_capture import validate_capture_inputs
    fifo = tmp_path / "dataset-fifo.jsonl"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="bounded regular file"):
        validate_capture_inputs(
            fifo, expected_dataset_sha256="0" * 64,
            model="Qwen/Qwen3-0.6B", model_revision=REV,
            group_size=4, seed=42, max_new_tokens=192,
        )


def test_capture_fsync_error_leaves_no_published_outputs(tmp_path, monkeypatch):
    import os
    import stat
    dataset, pinned = dataset_file(tmp_path)
    actual_fsync = os.fsync
    calls = []

    def rejected_fsync(fd):
        if stat.S_ISREG(os.fstat(fd).st_mode):
            calls.append(1)
            raise OSError("injected staged fsync failure")
        return actual_fsync(fd)

    monkeypatch.setattr(os, "fsync", rejected_fsync)
    with pytest.raises(OSError, match="injected staged fsync failure"):
        capture_rollout_groups(
            dataset, expected_dataset_sha256=pinned,
            output=tmp_path / "out.jsonl",
            manifest=tmp_path / "capture-manifest.json",
            tokenizer=ToyTokenizer(), sampler=lambda p, seed: "{}",
            model="Qwen/Qwen3-0.6B", model_revision=REV,
        )
    assert calls, "must exercise a real staging file fsync"
    assert not (tmp_path / "out.jsonl").exists()
    assert not (tmp_path / "capture-manifest.json").exists()
    assert not list(tmp_path.glob(".sre-grpo-*.stage"))


def test_manifest_collision_never_unlinks_any_published_rollout(
    tmp_path, monkeypatch
):
    """An lstat-then-unlink rollback could delete a competing replacement."""
    dataset, sha = dataset_file(tmp_path)
    output = tmp_path / "out.jsonl"
    manifest = tmp_path / "capture.json"
    original_unlink = Path.unlink

    def forbid_unlink(self, *args, **kwargs):
        if self == output:
            raise AssertionError(
                "never unlink a final rollout after its identity check: "
                "another writer may have replaced the path"
            )
        return original_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", forbid_unlink)

    def competing_sampler(prompt, seed):
        if not manifest.exists():
            manifest.write_bytes(b"competing-writer-manifest")
        return "{}"

    with pytest.raises(FileExistsError):
        capture_rollout_groups(
            dataset, expected_dataset_sha256=sha, output=output,
            manifest=manifest, tokenizer=ToyTokenizer(),
            sampler=competing_sampler,
            model="Qwen/Qwen3-0.6B", model_revision=REV,
        )
    assert manifest.read_bytes() == b"competing-writer-manifest"
    assert output.exists(), "orphan rollout is safer than a racy delete"
    assert not list(tmp_path.glob(".sre-grpo-*.stage"))


def test_cli_rejects_unsigned_or_missing_release_approval_before_model_import(tmp_path):
    dataset, sha = dataset_file(tmp_path)
    args = [
        sys.executable, str(ROOT / "scripts/sample_sre_grpo.py"),
        "--execute", "--lab-only",
        "--dataset", str(dataset),
        "--expected-dataset-sha256", sha,
        "--release-receipt", str(tmp_path / "missing-release.json"),
        "--expected-release-receipt-sha256", "0" * 64,
        "--approval", str(tmp_path / "missing-approval.json"),
        "--expected-approval-sha256", "0" * 64,
        "--keyring", str(tmp_path / "missing-keyring.json"),
        "--expected-keyring-sha256", "0" * 64,
        "--model", "Qwen/Qwen3-0.6B",
        "--revision", REV,
        "--output", str(tmp_path / "capture.jsonl"),
        "--manifest", str(tmp_path / "capture.json"),
    ]
    rejected = subprocess.run(args, capture_output=True, text=True, cwd=ROOT)
    assert rejected.returncode == 3
    assert "release receipt" in rejected.stderr.lower()
    assert not (tmp_path / "capture.jsonl").exists()
    assert not (tmp_path / "capture.json").exists()


def test_capture_manifest_binds_the_verified_independent_training_admission(tmp_path):
    from agentic_aiops.grpo_training import load_episodes

    dataset, pinned = dataset_file(tmp_path)
    episode = next(ep for ep in load_episodes(dataset) if ep.split == "train")
    admission = {
        "schema_version": "sre.grpo.training-admission/v1",
        "status": "TRAINING_ADMISSION_AUTHORIZED",
        "release_receipt_sha256": "1" * 64,
        "approval_sha256": "2" * 64,
        "keyring_sha256": "3" * 64,
        "train_dataset_sha256": pinned,
        "train_manifest_sha256": "4" * 64,
        "train_receipt_ledger_sha256": "5" * 64,
        "approver_id": "independent-data-owner",
        "key_id": "dataset-release-key-2026",
        "episode_count": 1,
        "episodes": (episode,),
        "training_admission_authorized": True,
        "production_eligible": False,
        "source_authenticated": False,
        "live_fault_injection_verified": False,
        "model_runtime_independently_verified": False,
    }

    result = capture(
        tmp_path,
        lambda prompt, seed: "{}",
        admission=admission,
    )
    manifest = json.loads((tmp_path / "capture-manifest.json").read_text())

    assert result["training_admission_authorized"] is True
    assert manifest["training_admission_authorized"] is True
    assert manifest["training_admission"] == {
        "status": "TRAINING_ADMISSION_AUTHORIZED",
        "release_receipt_sha256": "1" * 64,
        "approval_sha256": "2" * 64,
        "keyring_sha256": "3" * 64,
        "train_dataset_sha256": pinned,
        "train_manifest_sha256": "4" * 64,
        "train_receipt_ledger_sha256": "5" * 64,
        "approver_id": "independent-data-owner",
        "key_id": "dataset-release-key-2026",
        "episode_count": 1,
    }
    assert manifest["production_release_authorized"] is False


@pytest.mark.parametrize("mutation", ["dataset_sha", "episode_inventory", "approval_flag"])
def test_capture_rejects_unbound_training_admission_before_sampler(tmp_path, mutation):
    from agentic_aiops.grpo_training import load_episodes

    dataset, pinned = dataset_file(tmp_path)
    episode = next(ep for ep in load_episodes(dataset) if ep.split == "train")
    admission = {
        "schema_version": "sre.grpo.training-admission/v1",
        "status": "TRAINING_ADMISSION_AUTHORIZED",
        "release_receipt_sha256": "1" * 64,
        "approval_sha256": "2" * 64,
        "keyring_sha256": "3" * 64,
        "train_dataset_sha256": pinned,
        "train_manifest_sha256": "4" * 64,
        "train_receipt_ledger_sha256": "5" * 64,
        "approver_id": "independent-data-owner",
        "key_id": "dataset-release-key-2026",
        "episode_count": 1,
        "episodes": (episode,),
        "training_admission_authorized": True,
        "production_eligible": False,
        "source_authenticated": False,
        "live_fault_injection_verified": False,
        "model_runtime_independently_verified": False,
    }
    if mutation == "dataset_sha":
        admission["train_dataset_sha256"] = "0" * 64
    elif mutation == "episode_inventory":
        admission["episodes"] = ()
    else:
        admission["training_admission_authorized"] = False

    calls = []
    with pytest.raises(ValueError, match="admission"):
        capture(tmp_path, lambda prompt, seed: calls.append(seed), admission=admission)
    assert calls == []
    assert not (tmp_path / "out.jsonl").exists()
    assert not (tmp_path / "capture-manifest.json").exists()
