"""Offline notification pairing with a deliberate native planner double."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'demo/go-observe/alert_resolution.py'


@pytest.mark.parametrize('fault', [None, 'group', 'scope', 'fingerprint', 'start', 'end', 'member',
                                  'truncation', 'duplicate', 'alias', 'plan', 'label', 'refiring'])
def test_resolution_pair(tmp_path, fault):
    target = {'cluster': 'lab', 'namespace': 'demo', 'deployment': 'checkout'}
    labels = {**target, 'alertname': 'TestFailure', 'instance': 'fixture'}
    firing = {'status': 'firing', 'groupKey': 'group-1', 'truncatedAlerts': 0,
              'commonLabels': target, 'alerts': [{'status': 'firing', 'fingerprint': 'a'*16,
                  'labels': labels, 'startsAt': '2026-01-01T00:00:00.123456789Z',
                  'endsAt': '2026-01-01T00:10:00Z'}]}
    resolved = copy.deepcopy(firing)
    resolved['status'] = resolved['alerts'][0]['status'] = 'resolved'
    resolved['alerts'][0]['endsAt'] = '2026-01-01T00:00:00.123456790Z'
    member = resolved['alerts'][0]
    if fault == 'group': resolved['groupKey'] = 'different'
    elif fault == 'scope': resolved['commonLabels']['namespace'] = 'other'
    elif fault == 'fingerprint': member['fingerprint'] = 'b'*16
    elif fault == 'start': member['startsAt'] = '2026-01-01T00:00:00Z'
    elif fault == 'end': member['endsAt'] = member['startsAt']
    elif fault == 'member': resolved['alerts'].append(copy.deepcopy(member))
    elif fault == 'truncation': resolved['truncatedAlerts'] = 1
    elif fault == 'alias': member['Status'] = 'resolved'
    elif fault == 'label': member['labels']['instance'] = 'other'
    elif fault == 'refiring': member['status'] = 'firing'
    paths = [tmp_path / name for name in ('firing.json', 'plan.json', 'resolved.json')]
    paths[0].write_text(json.dumps(firing))
    paths[1].write_bytes(b'wrong plan\n' if fault == 'plan' else b'canonical plan\n')
    raw = json.dumps(resolved)
    if fault == 'duplicate': raw = raw.replace('"status": "resolved"', '"status": "resolved", "status": "resolved"', 1)
    paths[2].write_text(raw)
    native = tmp_path / 'native'
    native.write_text(f'#!{sys.executable}\nimport sys\nassert sys.argv[1] == "plan-alert" and sys.argv[-2:] == ["--out", "-"]\nprint("canonical plan")\n')
    native.chmod(0o700)
    before = [p.read_bytes() for p in paths]
    result = subprocess.run([sys.executable, str(SCRIPT), '--firing', str(paths[0]), '--plan', str(paths[1]),
                             '--resolved', str(paths[2]), '--native-cli', str(native), '--cluster', 'lab',
                             '--namespace', 'demo', '--deployment', 'checkout'], capture_output=True, timeout=10)
    assert [p.read_bytes() for p in paths] == before
    if fault is None:
        assert result.returncode == 0, result.stderr
        receipt = json.loads(result.stdout)
        assert receipt['status'] == 'RESOLUTION_NOTIFICATION_MATCHED'
        assert receipt['member_count'] == 1
        assert receipt['resolved_sha256'] == hashlib.sha256(before[2]).hexdigest()
        assert all(receipt[k] is False for k in ('source_authenticated', 'root_cause_verified',
                                                 'recovery_verified', 'execution_authorized', 'retry_authorized'))
    else:
        assert result.returncode == 3 and not result.stdout, (result.stdout, result.stderr)
