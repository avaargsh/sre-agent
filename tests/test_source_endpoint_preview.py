"""Source preview identity tests; no Go, wheel build or live services required."""
import importlib.util
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("source_preview", ROOT / "scripts/verify_installed_endpoint.py")
preview = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preview)


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], stderr=subprocess.DEVNULL).strip().decode()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init")
    git(root, "config", "user.email", "fixture@example.invalid")
    git(root, "config", "user.name", "Fixture")
    (root / "tracked.txt").write_text("original", encoding="utf-8")
    (root / ".gitignore").write_text("ignored.txt\n", encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-m", "fixture")
    monkeypatch.setattr(preview, "ROOT", root)
    home = tmp_path / "home"
    home.mkdir()
    return root, git(root, "rev-parse", "HEAD"), git(root, "rev-parse", "HEAD^{tree}"), preview.source_env(home)


def test_source_identity_matches_exact_tree(repo):
    root, sha, tree, env = repo
    assert preview.source_identity(sha, env) == (tree, 2)
    with pytest.raises(preview.SmokeCheckError, match="SOURCE_PIN_MISMATCH"):
        preview.source_identity("0" * 40, env)


def test_ignored_input_rejected(repo):
    root, sha, tree, env = repo
    (root / "ignored.txt").write_text("ignored", encoding="utf-8")
    with pytest.raises(preview.SmokeCheckError, match="SOURCE_NOT_CLEAN"):
        preview.source_identity(sha, env)


def test_assume_unchanged_content_tamper_rejected(repo):
    root, sha, tree, env = repo
    git(root, "update-index", "--assume-unchanged", "tracked.txt")
    (root / "tracked.txt").write_text("tampered", encoding="utf-8")
    assert not git(root, "status", "--porcelain")
    with pytest.raises(preview.SmokeCheckError, match="SOURCE_BLOB_MISMATCH"):
        preview.source_identity(sha, env)


def test_retention_refuses_existing_or_checkout_directory(repo, tmp_path):
    root, sha, tree, env = repo
    with pytest.raises(preview.SmokeCheckError, match="INSTALL_PARENT_INVALID"):
        preview.retain_path(root / "new")
    existing = tmp_path / "existing"
    existing.mkdir()
    with pytest.raises(preview.SmokeCheckError, match="INSTALL_EXISTS"):
        preview.retain_path(existing)
    assert preview.retain_path(tmp_path / "new") == tmp_path / "new"


def test_source_keeps_build_env_separate(tmp_path, monkeypatch):
    for key in ("GIT_DIR", "GOFLAGS", "KUBECONFIG", "PIP_CONFIG_FILE", "PYTHONPATH"):
        monkeypatch.setenv(key, "foreign-value")
    env = preview.source_env(tmp_path)
    assert not any(key in env for key in ("GIT_DIR", "KUBECONFIG", "PYTHONPATH"))
    assert env["GOFLAGS"] == "" and env["CGO_ENABLED"] == "0"
    assert env["GOTOOLCHAIN"] == "local" and env["GIT_TERMINAL_PROMPT"] == "0"
