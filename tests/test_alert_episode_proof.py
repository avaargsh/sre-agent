"""Rehashed but contradictory local episode proof must not pass review."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'demo/go-observe/verify_alert_episode_proof.py'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':')) + '\n').encode('ascii')


@pytest.mark.parametrize('fault', [None, 'representative', 'variant-plan', 'variant-start', 'authority', 'record-key', 'journal-receipt', 'extra'])
def test_proof(tmp_path, fault):
    root, journal = tmp_path / 'episode', tmp_path / 'journal'
    root.mkdir()
    journal.mkdir()
    scope = {'cluster': 'lab', 'namespace': 'demo', 'deployment': 'checkout'}
    fingerprint = 'a' * 16
    firing = {'status': 'firing', 'groupKey': 'g1', 'truncatedAlerts': 0, 'commonLabels': scope,
              'alerts': [{'status': 'firing', 'fingerprint': fingerprint, 'labels': scope,
                          'startsAt': '2026-01-01T00:00:00.000000001Z'}]}
    resolved = copy.deepcopy(firing)
    resolved['status'] = resolved['alerts'][0]['status'] = 'resolved'
    resolved['alerts'][0]['endsAt'] = '2026-01-01T00:01:00Z'
    variant = {**copy.deepcopy(firing), 'commonAnnotations': {'summary': 'variant'}}
    if fault == 'variant-start':
        variant['alerts'][0]['startsAt'] = '2026-01-01T00:00:00.000000002Z'
    raw, resolved_raw, variant_raw = map(encoded, (firing, resolved, variant))
    plan = (sha(raw) + '\n').encode()
    variant_plan = (sha(variant_raw) + '\n').encode()
    if fault == 'variant-plan':
        variant_plan = b'rehashed wrong plan\n'
    first, second = [sha((sha(a) + ':' + sha(b)).encode()) for a, b in ((raw, plan), (variant_raw, variant_plan))]
    episode = sha(encoded(['sre.alert-episode/v1', scope, 'g1', [[fingerprint, scope, '2026-01-01T00:00:00+00:00', 1]]]))
    key = sha(('sre.alert-resolution-record/v1:' + ':'.join(map(sha, (raw, plan, resolved_raw)))).encode())
    entry = journal / ('resolution-' + key)
    entry.mkdir()
    flags = dict(source_authenticated=False, root_cause_verified=False, recovery_verified=False,
                 execution_authorized=False, retry_authorized=False)
    receipt = dict(schema_version='sre.alert-resolution/v1', status='RESOLUTION_NOTIFICATION_MATCHED',
                   firing_sha256=sha(raw), plan_sha256=sha(plan), resolved_sha256=sha(resolved_raw),
                   member_count=1, record_sha256=key, **flags)
    if fault == 'journal-receipt': receipt['member_count'] = True
    for name, data in {'firing.json': raw, 'plan.json': plan, 'resolved.json': resolved_raw,
                       'receipt.json': encoded(receipt)}.items():
        (entry / name).write_bytes(data)
    def admission(delivery, body, status):
        return dict(status=status, delivery_sha256=delivery, raw_alert_sha256=sha(body),
                    episode_sha256=episode, representative_delivery_sha256=first,
                    investigation_started=False, source_authenticated=False, execution_authorized=False,
                    transport_peer_authenticated=True)
    marker = dict(episode_sha256=episode, delivery_sha256=first)
    replay, variant_receipt = admission(first, raw, 'REUSED'), admission(second, variant_raw, 'ACCEPTED')
    if fault == 'representative': marker['delivery_sha256'] = second
    if fault == 'authority': variant_receipt['execution_authorized'] = True
    if fault == 'record-key': key = '0' * 64
    for name, data in {'representative.json': encoded(marker), 'firing-replay.json': encoded(replay),
                       'variant-receipt.json': encoded(variant_receipt), 'variant-alert.json': variant_raw,
                       'variant-plan.json': variant_plan, 'resolution-record-key.txt': (key+'\n').encode()}.items():
        (root / name).write_bytes(data)
    if fault == 'extra': (root / 'extra').write_text('extra')
    cli = tmp_path / 'native'
    cli.write_text(f'#!{sys.executable}\nimport hashlib, pathlib, sys\nassert sys.argv[1] == "plan-alert"\nprint(hashlib.sha256(pathlib.Path(sys.argv[3]).read_bytes()).hexdigest())\n')
    cli.chmod(0o700)
    before = {str(p): p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()}
    run = subprocess.run([sys.executable, str(SCRIPT), '--episode-proof', str(root), '--resolution-record', str(entry),
                          '--native-cli', str(cli), '--cluster', 'lab', '--namespace', 'demo', '--deployment', 'checkout'],
                         capture_output=True, timeout=10)
    assert {str(p): p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()} == before
    if fault is None:
        assert run.returncode == 0, run.stderr
        result = json.loads(run.stdout)
        assert result['status'] == 'STRUCTURALLY_LINKED' and result['episode_sha256'] == episode
        assert result['production_eligible'] is False and result['recovery_verified'] is False
    else:
        assert run.returncode == 3 and not run.stdout, (run.stdout, run.stderr)
