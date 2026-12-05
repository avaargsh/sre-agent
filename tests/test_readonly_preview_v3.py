"""Versioned readonly preview inventory and installed entrypoint selection."""
import gzip
import importlib.util
import io
from pathlib import Path
import tarfile

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/readonly_preview.py'
spec = importlib.util.spec_from_file_location('readonly_preview', SCRIPT)
preview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preview)
COMMIT, TREE = 'a'*40, 'b'*40
EVENT = 'demo/go-observe/render_alert_event_report.py'


def fixture(modes):
    return {name: ('synthetic: ' + name).encode() for name in modes}


@pytest.mark.parametrize('version,count', [('v1', 10), ('v2', 36), ('v3', 37), ('v4', 38), ('v5', 39)])
def test_version_roundtrip(version, count):
    modes = {'v1': preview.FILES_V1, 'v2': preview.FILES_V2, 'v3': preview.FILES_V3, 'v4': preview.FILES_V4, 'v5': preview.FILES}[version]
    files = fixture(modes)
    archive = preview.make_archive(COMMIT, TREE, files)
    manifest, restored = preview.verify_archive(archive, preview.sha256(archive), COMMIT)
    assert manifest['schema_version'] == 'sre.readonly-preview/' + version
    assert restored == files and len(restored) == count
    assert (EVENT in restored) is (version in ('v3', 'v4', 'v5'))
    assert manifest['production_eligible'] is False


@pytest.mark.parametrize('fault', ['missing-event', 'downgrade', 'old-claims-new', 'event-mode', 'missing-helper'])
def test_reject_version_mismatch(fault):
    files = fixture(preview.FILES_V2 if fault == 'old-claims-new' else preview.FILES)
    manifest = preview.canonical(preview.manifest_for(COMMIT, TREE, files))
    if fault == 'downgrade':
        manifest = manifest.replace(b'preview/v5', b'preview/v2')
    if fault == 'old-claims-new':
        manifest = manifest.replace(b'preview/v2', b'preview/v3')
    parts = {**files, 'manifest.json': manifest}
    if fault == 'missing-event':
        del parts[EVENT]
    if fault == 'missing-helper':
        del parts['demo/go-observe/alert_event_evidence.py']
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, content in sorted(parts.items()):
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            entry.mode = 0o777 if fault == 'event-mode' and name == EVENT else preview.FILES.get(name, 0o644)
            archive.addfile(entry, io.BytesIO(content))
    raw = gzip.compress(buf.getvalue(), mtime=0)
    with pytest.raises(ValueError):
        preview.verify_archive(raw, preview.sha256(raw), COMMIT)


@pytest.mark.parametrize('version,count', [('v2', 7), ('v3', 8), ('v4', 8), ('v5', 8)])
def test_version_specific_entrypoints(version, count):
    entrypoints = preview.alert_entrypoints(version)
    assert len(entrypoints) == count
    assert ('render_alert_event_report.py' in entrypoints) is (version in ('v3', 'v4', 'v5'))
    modes = preview.FILES_V2 if version == 'v2' else preview.FILES
    assert all('demo/go-observe/' + name in modes for name in entrypoints)
