"""Worker acceptance using synthetic evidence and actual subprocesses."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'demo/go-observe/alert_worker.py'


def assert_status(delivery, results, expected, key):
    result = subprocess.run([sys.executable, str(SCRIPT.with_name('alert_status.py')),
                             '--delivery', str(delivery), '--results', str(results)],
                            capture_output=True, timeout=5)
    assert result.returncode == (3 if expected == 'UNKNOWN' else 0), result.stderr
    body = json.loads(result.stdout)
    assert body['status'] == expected
    assert body['delivery_sha256'] == (None if expected == 'UNKNOWN' else key)
    assert all(body[flag] is False for flag in ('retry_authorized', 'source_authenticated',
               'root_cause_verified', 'recovery_verified', 'execution_authorized'))


@pytest.mark.parametrize('fault', [None, 'ineligible-topology', 'changed', 'investigate', 'review', 'report', 'candidate', 'followup'])
def test_consume(tmp_path, fault):
    spool, results = tmp_path / 'spool', tmp_path / 'results'
    spool.mkdir(mode=0o700)
    results.mkdir(mode=0o700)
    raw, plan = b'alert bytes', b'plan bytes'
    sha = lambda value: hashlib.sha256(value).hexdigest()
    key = sha((sha(raw) + ':' + sha(plan)).encode('ascii'))
    delivery = spool / ('delivery-' + key)
    delivery.mkdir(mode=0o700)
    (delivery / 'alert.json').write_bytes(b'changed' if fault == 'changed' else raw)
    (delivery / 'plan.json').write_bytes(plan)
    binary = tmp_path / 'fake-cli'
    binary.write_text(f'#!{sys.executable}\nFAULT = {fault!r}\n' + '''import hashlib, json, pathlib, sys
cmd = sys.argv[1]
args = dict(zip(sys.argv[2::2], sys.argv[3::2])) if cmd != 'render-rca' else {}
incident = {'incident_id': 'alert-1', 'summary': 'synthetic', 'severity': 'sev2'}
evidence = [{'evidence_id': 'a', 'source': 'kubernetes', 'attributes': {
    'desired_replicas': '0', 'ready_replicas': '0', 'generation': '2',
    'observed_generation': '2', 'pods_json': '[]'}},
    {'evidence_id': 'b', 'source': 'prometheus'}]
if FAULT == 'followup':
    evidence[0]['attributes'].update(desired_replicas='1', pods_json='[{"uid":"p","name":"pod","phase":"Running"}]')
bundle = {'incident': incident, 'evidence': evidence, 'hypotheses': [], 'metadata': {'bundle_sha256': 'a'*64}}
if cmd == 'investigate-alert':
    if FAULT == 'investigate': sys.exit(3)
    pathlib.Path(args['--out']).write_text(json.dumps(bundle))
elif cmd == 'verify-alert-evidence':
    if FAULT == 'review': sys.exit(3)
    print(json.dumps({'schema_version': 'sre.alert-evidence-review/v1', 'status': 'STRUCTURALLY_LINKED', 'incident_id': 'alert-1', 'canonical_bundle_sha256': 'a'*64, 'evidence_count': 2, 'raw_alert_sha256': hashlib.sha256(pathlib.Path(args['--alert-file']).read_bytes()).hexdigest(), 'plan_file_sha256': hashlib.sha256(pathlib.Path(args['--plan']).read_bytes()).hexdigest(), 'source_authenticated': False, 'authorizes_execution': False, 'root_cause_verified': False, 'recovery_verified': False}))
elif cmd == 'render-rca':
    payload = json.loads(pathlib.Path(sys.argv[2]).read_text())
    assert 'metadata' not in payload
    candidates = [{'hypothesis_id': h['hypothesis_id'], 'statement': h['statement'],
                   'supplied_status': h['status'], 'evidence_ids': h['evidence_ids'],
                   'missing_evidence_ids': [], 'ambiguous_evidence_ids': [], 'references_resolved': True}
                  for h in payload['hypotheses']]
    print(json.dumps({'schema_version': 'rca-report/v1', 'incident': incident, 'evidence': evidence, 'hypotheses': [] if FAULT == 'candidate' else candidates, 'duplicate_evidence_ids': [], 'independently_verified': False, 'execution_authorized': FAULT == 'report'}))
elif cmd == 'followup-alert-readiness':
    assert FAULT == 'followup'
    sys.exit(3)
else: sys.exit(2)
''')
    binary.chmod(0o700)
    args = [sys.executable, str(SCRIPT), '--delivery', str(delivery), '--results', str(results),
            '--native-cli', str(binary), '--rca-cli', str(binary), '--cluster', 'lab',
            '--namespace', 'demo', '--deployment', 'checkout', '--kube-api', 'http://127.0.0.1:1',
            '--prometheus', 'http://127.0.0.1:2', '--query', 'up', '--readiness-followup']
    if fault == 'ineligible-topology':
        args += ['--topology-followup', '--service', 'svc', '--service-uid', 'uid',
                 '--expected-selector', 'app=checkout', '--expected-target-port', '8080']
    assert_status(delivery, results, 'UNKNOWN' if fault == 'changed' else 'PENDING', key)
    run = subprocess.run(args, capture_output=True, timeout=15)
    published = results / ('delivery-' + key)
    if fault in (None, 'ineligible-topology'):
        assert run.returncode == 0, run.stderr
        receipt = json.loads(run.stdout)
        assert receipt['status'] == 'REVIEWED' and receipt['execution_authorized'] is False
        assert receipt['schema_version'] == 'sre.alert-worker/v2'
        report = json.loads((published / 'rca.json').read_bytes())
        assert [(h['hypothesis_id'], h['supplied_status'], h['evidence_ids']) for h in report['hypotheses']] == [
            ('alert-scale-zero', 'unverified', ['a'])]
        assert json.loads((published / 'evidence.json').read_bytes())['hypotheses'] == []
        assert not (published / '.diagnostic-input.json').exists()
        assert receipt['files']['rca.json'] == sha((published / 'rca.json').read_bytes())
        assert (published / 'alert.json').read_bytes() == raw
        assert_status(delivery, results, 'REVIEWED', key)
        assert subprocess.run(args, capture_output=True, timeout=15).returncode == 3
        assert_status(delivery, results, 'REVIEWED', key)
        # A repinned report with a missing candidate must not be REVIEWED.
        report['hypotheses'] = []
        report_raw = json.dumps(report).encode()
        (published / 'rca.json').write_bytes(report_raw)
        receipt['files']['rca.json'] = sha(report_raw)
        (published / 'receipt.json').write_text(json.dumps(receipt))
        assert_status(delivery, results, 'UNKNOWN', key)
        # Byte corruption also remains fail-closed.
        (published / 'rca.json').write_bytes(b'changed')
        assert_status(delivery, results, 'UNKNOWN', key)
    else:
        assert run.returncode == 3 and not run.stdout and not published.exists()
        if fault != 'changed':
            assert (results / ('.claim-' + key)).is_dir()
        assert_status(delivery, results, 'UNKNOWN' if fault == 'changed' else 'HOLD', key)
