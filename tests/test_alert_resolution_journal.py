"""Local archive contract using the existing association gate and planner double."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'demo/go-observe/alert_resolution_journal.py'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize('fault', [None, 'late', 'plan', 'receipt', 'bytes', 'extra', 'symlink', 'claim', 'distinct'])
def test_journal(tmp_path, fault):
    root = tmp_path / 'journal'
    root.mkdir(mode=0o700)
    target = {'cluster': 'lab', 'namespace': 'demo', 'deployment': 'checkout'}
    firing = {'status': 'firing', 'groupKey': 'g1', 'truncatedAlerts': 0, 'commonLabels': target,
              'alerts': [{'status': 'firing', 'fingerprint': 'a'*16, 'labels': target,
                          'startsAt': '2026-01-01T00:00:00.000000001Z'}]}
    resolved = json.loads(json.dumps(firing))
    resolved['status'] = resolved['alerts'][0]['status'] = 'resolved'
    resolved['alerts'][0]['endsAt'] = '2026-01-01T00:01:00Z'
    if fault == 'late':
        resolved['alerts'][0]['startsAt'] = '2026-01-01T00:00:00Z'
    paths = [tmp_path / name for name in ('firing.json', 'plan.json', 'resolved.json')]
    paths[0].write_text(json.dumps(firing))
    paths[1].write_bytes(b'wrong\n' if fault == 'plan' else b'canonical plan\n')
    paths[2].write_text(json.dumps(resolved))
    native = tmp_path / 'native'
    native.write_text(f'#!{sys.executable}\nimport sys\nassert sys.argv[1] == "plan-alert"\nprint("canonical plan")\n')
    native.chmod(0o700)
    args = [sys.executable, str(SCRIPT), '--firing', str(paths[0]), '--plan', str(paths[1]),
            '--resolved', str(paths[2]), '--native-cli', str(native), '--cluster', 'lab',
            '--namespace', 'demo', '--deployment', 'checkout', '--journal', str(root)]
    original = [p.read_bytes() for p in paths]
    def call():
        return subprocess.run(args, capture_output=True, timeout=15)
    def rejected(result):
        assert result.returncode == 3 and not result.stdout, result.stderr
    first = call()
    assert [p.read_bytes() for p in paths] == original
    if fault in ('late', 'plan'):
        rejected(first)
        assert not list(root.iterdir())
        return
    assert first.returncode == 0, first.stderr
    receipt = json.loads(first.stdout)
    assert receipt['journal_status'] == 'RECORDED'
    key = receipt['record_sha256']
    record = root / ('resolution-' + key)
    assert list(root.iterdir()) == [record]
    assert set(p.name for p in record.iterdir()) == {'firing.json', 'plan.json', 'resolved.json', 'receipt.json'}
    assert [ (record / p.name).read_bytes() for p in paths ] == original
    stored = json.loads((record / 'receipt.json').read_bytes())
    assert stored['record_sha256'] == key
    assert stored['resolved_sha256'] == sha(original[2])
    assert all(stored[k] is False for k in ('source_authenticated', 'root_cause_verified',
               'recovery_verified', 'execution_authorized', 'retry_authorized'))
    if fault == 'receipt':
        (record / 'receipt.json').write_text('{}')
    elif fault == 'bytes':
        (record / 'resolved.json').write_bytes(b'changed')
    elif fault == 'extra':
        (record / 'extra').write_bytes(b'unknown')
    elif fault == 'symlink':
        moved = tmp_path / 'moved'
        record.rename(moved)
        record.symlink_to(moved, target_is_directory=True)
    elif fault == 'claim':
        (root / ('.claim-' + key)).mkdir(mode=0o700)
    elif fault == 'distinct':
        resolved['alerts'][0]['endsAt'] = '2026-01-01T00:02:00Z'
        paths[2].write_text(json.dumps(resolved))
        second = call()
        assert second.returncode == 0, second.stderr
        assert json.loads(second.stdout)['record_sha256'] != key
        assert len(list(root.iterdir())) == 2
        assert (record / 'resolved.json').read_bytes() == original[2]
        return
    before = {p.name: p.read_bytes() for p in record.iterdir()}
    second = call()
    if fault is None:
        assert second.returncode == 0, second.stderr
        assert json.loads(second.stdout) == {**receipt, 'journal_status': 'REUSED'}
    else:
        rejected(second)
    assert {p.name: p.read_bytes() for p in record.iterdir()} == before
    assert [p.read_bytes() for p in paths] == original
