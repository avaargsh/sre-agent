"""One-command offline installation using the strict historical archive reader."""
import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/readonly_preview.py"
spec = importlib.util.spec_from_file_location("readonly_preview", SCRIPT)
preview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preview)
COMMIT, TREE = "a" * 40, "b" * 40


@pytest.fixture
def archive(tmp_path):
    files = {name: ("synthetic fixture: " + name).encode() for name in preview.FILES}
    raw = preview.make_archive(COMMIT, TREE, files)
    path = tmp_path / "preview.tar.gz"
    path.write_bytes(raw)
    return path, preview.sha256(raw), files


def test_verify_before_create(archive, tmp_path, monkeypatch):
    path, pin, _ = archive
    monkeypatch.setattr(preview, "install_venv", lambda *a: pytest.fail("executed before validation"))
    for supplied in (("0" * 64, COMMIT, TREE), (pin, "0" * 40, TREE), (pin, COMMIT, "0" * 40)):
        dest = tmp_path / "new"
        with pytest.raises(ValueError):
            preview.install(path, *supplied, dest)
        assert not dest.exists()


@pytest.mark.parametrize("kind", ["directory", "file", "symlink", "dangling"])
def test_no_overwrite(archive, tmp_path, monkeypatch, kind):
    path, pin, _ = archive
    existing = tmp_path / "existing"
    existing.write_bytes(b"keep")
    dest = tmp_path / "dest"
    if kind == "directory":
        dest.mkdir()
        (dest / "sentinel").write_bytes(b"keep")
    elif kind == "file":
        dest.write_bytes(b"keep")
    else:
        dest.symlink_to(existing if kind == "symlink" else tmp_path / "missing")
    monkeypatch.setattr(preview, "install_venv", lambda *a: pytest.fail("executed against existing target"))
    with pytest.raises(ValueError, match="new installation directory"):
        preview.install(path, pin, COMMIT, TREE, dest)
    assert existing.read_bytes() == b"keep"
    if kind == "directory":
        assert (dest / "sentinel").read_bytes() == b"keep"
    if kind == "file":
        assert dest.read_bytes() == b"keep"
    if kind in ("symlink", "dangling"):
        assert dest.is_symlink()


@pytest.mark.parametrize("fault", [None, "pip", "smoke", "tamper"])
def test_install_smokes_final_venv_then_publishes(archive, tmp_path, monkeypatch, fault):
    path, pin, files = archive
    dest = tmp_path / "install with spaces"
    monkeypatch.setenv("PIP_TARGET", "/unexpected")
    monkeypatch.setenv("PIP_REQUIREMENT", "https://invalid.local/requirements.txt")
    monkeypatch.setenv("PYTHONPATH", "/unexpected")
    def install_venv(root, work, venv, env):
        assert root == dest and venv == dest / ".venv" and not work.is_relative_to(root)
        assert env["PIP_NO_INDEX"] == "1" and not {"PIP_TARGET", "PIP_REQUIREMENT", "PYTHONPATH"} & env.keys()
        assert not (root / "installation.json").exists()
        if fault == "pip":
            raise ValueError("pip failed")
        venv.mkdir()
    def smoke(root, work, venv, version, env):
        assert root == dest and venv.is_dir() and version == "v4"
        assert not (root / "installation.json").exists()
        for name, content in files.items():
            assert (root / name).read_bytes() == content
            assert (root / name).stat().st_mode & 0o777 == preview.FILES[name]
        if fault == "smoke":
            raise ValueError("smoke failed")
        if fault == "tamper":
            (root / preview.NATIVE).write_bytes(b"modified")
        return {"status": "PASS", "production_eligible": False}
    monkeypatch.setattr(preview, "install_venv", install_venv)
    monkeypatch.setattr(preview, "smoke_installed", smoke)
    if fault:
        with pytest.raises(ValueError):
            preview.install(path, pin, COMMIT, TREE, dest)
        assert not dest.exists()
        return
    result = preview.install(path, pin, COMMIT, TREE, dest)
    assert result["status"] == "INSTALLED" and result["source_tree"] == TREE
    assert result["archive_sha256"] == pin and result["source_commit"] == COMMIT
    assert result["smoke"]["status"] == "PASS"
    assert all(result[k] is False for k in ("execution_authorized", "production_eligible", "source_authenticated",
                                           "root_cause_verified", "recovery_verified"))
    assert json.loads((dest / "installation.json").read_bytes()) == result
    assert result["python_cli"] == ".venv/bin/agentic-aiops"
    assert (dest / "manifest.json").read_bytes() == preview.canonical(preview.manifest_for(COMMIT, TREE, files))
    assert dest.stat().st_mode & 0o777 == 0o700
