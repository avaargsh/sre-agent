"""Read-only status projection over synthetic local worker artifacts."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'demo/go-observe/alert_status.py'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize('case,expected', [('pending', 'PENDING'), ('claim', 'HOLD'),
    ('reviewed', 'REVIEWED'), ('claim_and_result', 'HOLD'), ('tamper', 'UNKNOWN'),
    ('repinned', 'UNKNOWN'), ('input_changed', 'UNKNOWN'), ('symlink', 'UNKNOWN')])
def test_status(tmp_path, case, expected):
    spool, results = tmp_path / 'spool', tmp_path / 'results'
    spool.mkdir(mode=0o700)
    results.mkdir(mode=0o700)
    raw, plan = b'alert', b'plan'
    key = sha((sha(raw) + ':' + sha(plan)).encode('ascii'))
    delivery = spool / ('delivery-' + key)
    delivery.mkdir(mode=0o700)
    (delivery / 'alert.json').write_bytes(raw)
    (delivery / 'plan.json').write_bytes(plan)
    dest = results / delivery.name
    if case in ('claim', 'claim_and_result'):
        (results / ('.claim-' + key)).mkdir(mode=0o700)
    if case in ('reviewed', 'claim_and_result', 'tamper', 'repinned', 'symlink'):
        dest.mkdir(mode=0o700)
        incident = {'incident_id': 'alert-1'}
        evidence = [{'evidence_id': 'a'}, {'evidence_id': 'b'}]
        bundle = {'incident': incident, 'evidence': evidence, 'hypotheses': [], 'metadata': {'bundle_sha256': 'a'*64}}
        review = {'schema_version': 'sre.alert-evidence-review/v1', 'status': 'STRUCTURALLY_LINKED',
                  'incident_id': 'alert-1', 'canonical_bundle_sha256': 'a'*64, 'evidence_count': 2,
                  'raw_alert_sha256': sha(raw), 'plan_file_sha256': sha(plan), 'source_authenticated': False,
                  'authorizes_execution': False, 'root_cause_verified': False, 'recovery_verified': False}
        report = {'schema_version': 'rca-report/v1', 'incident': incident, 'evidence': evidence, 'hypotheses': [],
                  'duplicate_evidence_ids': [], 'independently_verified': False, 'execution_authorized': case == 'repinned'}
        files = {'alert.json': raw, 'plan.json': plan, 'evidence.json': json.dumps(bundle).encode(),
                 'review.json': json.dumps(review).encode(), 'rca.json': json.dumps(report).encode()}
        for name, content in files.items():
            (dest / name).write_bytes(content)
        receipt = {'schema_version': 'sre.alert-worker/v1', 'status': 'REVIEWED', 'delivery_sha256': key,
                   'files': {name: sha(content) for name, content in files.items()}, 'source_authenticated': False,
                   'root_cause_verified': False, 'recovery_verified': False, 'execution_authorized': False}
        (dest / 'receipt.json').write_text(json.dumps(receipt))
        if case == 'tamper':
            (dest / 'rca.json').write_bytes(b'changed')
        if case == 'symlink':
            (dest / 'alert.json').unlink()
            (dest / 'alert.json').symlink_to(delivery / 'alert.json')
    if case == 'input_changed':
        (delivery / 'alert.json').write_bytes(b'changed')
    before = sorted((str(p.relative_to(tmp_path)), p.read_bytes() if p.is_file() else None) for p in tmp_path.rglob('*'))
    result = subprocess.run([sys.executable, str(SCRIPT), '--delivery', str(delivery), '--results', str(results)],
                            capture_output=True, timeout=5)
    assert result.returncode == (3 if expected == 'UNKNOWN' else 0), result.stderr
    body = json.loads(result.stdout)
    assert body['status'] == expected
    assert all(body[k] is False for k in ('retry_authorized', 'source_authenticated', 'root_cause_verified', 'execution_authorized'))
    after = sorted((str(p.relative_to(tmp_path)), p.read_bytes() if p.is_file() else None) for p in tmp_path.rglob('*'))
    assert before == after
