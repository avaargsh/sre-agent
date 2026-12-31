"""Adversarial content checks for the offline preview archive format."""
import gzip
import importlib.util
import io
import json
from pathlib import Path
import tarfile

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/readonly_preview.py"
spec = importlib.util.spec_from_file_location("readonly_preview", SCRIPT)
preview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preview)

COMMIT = "a" * 40
TREE = "b" * 40


@pytest.fixture
def files():
    return {name: ("synthetic fixture: " + name).encode() for name in preview.FILES}


def archive_parts(files, *, change_manifest=None, extra=None, skip=None, bad_mode=None, alias=None):
    manifest = preview.manifest_for(COMMIT, TREE, files)
    parts = {**files, "manifest.json": preview.canonical(manifest)}
    if change_manifest:
        parts["manifest.json"] = change_manifest(parts["manifest.json"])
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        entries = list(parts.items())
        if extra:
            entries.append(extra)
        for name, raw in entries:
            if name == skip:
                continue
            member = tarfile.TarInfo(name)
            member.size = len(raw)
            member.mode = preview.FILES.get(name, 0o644)
            if name == bad_mode:
                member.mode = 0o777
            if name == alias:
                member.type = tarfile.SYMTYPE
                member.linkname = "../outside"
                member.size = 0
            archive.addfile(member, io.BytesIO(raw))
    return gzip.compress(buffer.getvalue(), mtime=0)


def verify(raw, *, pin=None, commit=COMMIT):
    return preview.verify_archive(raw, pin or preview.sha256(raw), commit)


def test_archive_roundtrip_is_stable_and_denies_authority(files):
    raw = preview.make_archive(COMMIT, TREE, files)
    assert raw == preview.make_archive(COMMIT, TREE, dict(reversed(list(files.items()))))
    manifest, recovered = verify(raw)
    assert recovered == files
    assert manifest["schema_version"] == "sre.readonly-preview/v5"
    assert manifest["source_commit"] == COMMIT and manifest["source_tree"] == TREE
    assert manifest["platform"] == "linux-amd64"
    assert manifest["synthetic_demo"] is True
    for field in ("root_cause_verified", "execution_authorized", "source_authenticated",
                  "recovery_verified", "production_eligible"):
        assert manifest[field] is False
    assert manifest["files"][preview.NATIVE]["mode"] == 0o755


@pytest.mark.parametrize("kind", ["pin", "commit", "path", "duplicate", "absent", "mode", "symlink",
                                  "authority", "member-digest", "duplicate-key", "unexpected-field",
                                  "wrong-size", "wrong-tree", "truncated"])
def test_reject_malformed_or_repinned_archive(files, kind):
    raw = preview.make_archive(COMMIT, TREE, files)
    if kind == "pin":
        with pytest.raises(ValueError, match="SHA-256"):
            verify(raw, pin="c" * 64)
        return
    if kind == "commit":
        with pytest.raises(ValueError, match="commit"):
            verify(raw, commit="c" * 40)
        return
    if kind in ("path", "duplicate", "absent", "mode", "symlink"):
        params = {
            "path": {"extra": ("../outside", b"no")},
            "duplicate": {"extra": (preview.NATIVE, b"no")},
            "absent": {"skip": preview.WHEEL},
            "mode": {"bad_mode": preview.NATIVE},
            "symlink": {"alias": preview.WHEEL},
        }[kind]
        raw = archive_parts(files, **params)
    elif kind == "truncated":
        raw = raw[:-8]
    else:
        def corrupt(original):
            body = json.loads(original)
            if kind == "authority":
                body["execution_authorized"] = True
            if kind == "member-digest":
                body["files"][preview.NATIVE]["sha256"] = "0" * 64
            if kind == "duplicate-key":
                return original.replace(b'"source_commit":', b'"source_commit":"wrong","source_commit":', 1)
            if kind == "unexpected-field":
                body["attested"] = True
            if kind == "wrong-size":
                body["files"][preview.NATIVE]["size_bytes"] = 1
            if kind == "wrong-tree":
                body["source_tree"] = "wrong"
            return preview.canonical(body)
        raw = archive_parts(files, change_manifest=corrupt)
    with pytest.raises((ValueError, EOFError, tarfile.TarError, OSError)):
        verify(raw)


def test_expansion_bound(monkeypatch):
    monkeypatch.setattr(preview, "MAX_EXPANDED", 100)
    with pytest.raises(ValueError, match="expanded archive"):
        verify(gzip.compress(b"x" * 101))


def test_nonregular_archive_and_stale_output(tmp_path):
    source = tmp_path / "file"
    source.write_bytes(b"archive")
    alias = tmp_path / "alias"
    alias.symlink_to(source)
    with pytest.raises(OSError):
        preview.read_regular(alias, 100)
    empty = tmp_path / "existing"
    empty.mkdir()
    with pytest.raises(ValueError, match="new output directory"):
        preview.build(tmp_path, COMMIT, empty)


def test_historical_v1_package_remains_verifiable(files):
    old = {name: files[name] for name in preview.FILES_V1}
    manifest, recovered = verify(preview.make_archive(COMMIT, TREE, old))
    assert manifest["schema_version"] == "sre.readonly-preview/v1"
    assert recovered == old
    # A v2 manifest cannot silently claim a v1 subset.
    raw = archive_parts(old, change_manifest=lambda data: data.replace(b'preview/v1', b'preview/v2'))
    with pytest.raises(ValueError, match="manifest"):
        verify(raw)


@pytest.mark.parametrize("name", ["alert_worker.py", "alert_status.py", "alert_episode_index.py",
                                  "alert_change_timeline.py", "render_alert_topology_report.py",
                                  "sre-agent-ownership-rbac.yaml"])
def test_v2_requires_complete_worker_inventory(files, name):
    old = {path: files[path] for path in preview.FILES_V2}
    raw = archive_parts(old, skip="demo/go-observe/" + name)
    with pytest.raises(ValueError, match="inventory|manifest"):
        verify(raw)

def test_v4_requires_separate_event_rbac(files):
    raw = archive_parts(files, skip="demo/go-observe/sre-agent-event-rbac.yaml")
    with pytest.raises(ValueError, match="inventory|manifest"):
        verify(raw)


def test_v5_requires_ccp_gpu_smoke(files):
    raw = archive_parts(files, skip="scripts/verify_installed_ccp_gpu.py")
    with pytest.raises(ValueError, match="inventory|manifest"):
        verify(raw)
