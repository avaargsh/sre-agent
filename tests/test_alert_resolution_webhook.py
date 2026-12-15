"""Actual loopback HTTP, local journal, deliberately substituted Go planner."""
import copy
import hashlib
import http.client
import json
from pathlib import Path
import sys
import threading

import pytest

DEMO = Path(__file__).resolve().parents[1] / 'demo/go-observe'
sys.path.insert(0, str(DEMO))
import alert_webhook
sys.path.remove(str(DEMO))


def post(server, raw, token='test-token'):
    conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=10)
    try:
        conn.request('POST', '/alerts', raw, {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        response = conn.getresponse()
        return response.status, json.loads(response.read())
    finally:
        conn.close()


@pytest.mark.parametrize('fault', [None, 'late', 'wrong-token', 'changed-firing', 'default', 'duplicate-json'])
def test_resolved_admission(tmp_path, fault, monkeypatch):
    monkeypatch.syspath_prepend(str(DEMO))
    spool, journal = tmp_path / 'spool', tmp_path / 'journal'
    spool.mkdir(mode=0o700)
    journal.mkdir(mode=0o700)
    target = {'cluster': 'lab', 'namespace': 'demo', 'deployment': 'checkout'}
    firing = {'status': 'firing', 'groupKey': 'g1', 'truncatedAlerts': 0, 'commonLabels': target,
              'alerts': [{'status': 'firing', 'fingerprint': 'a'*16, 'labels': target,
                          'startsAt': '2026-01-01T00:00:00.000000001Z'}]}
    resolved = copy.deepcopy(firing)
    resolved['status'] = resolved['alerts'][0]['status'] = 'resolved'
    resolved['alerts'][0]['endsAt'] = '2026-01-01T00:01:00Z'
    raw = json.dumps(firing).encode()
    plan = b'canonical plan\n'
    sha = lambda value: hashlib.sha256(value).hexdigest()
    key = sha((sha(raw) + ':' + sha(plan)).encode('ascii'))
    delivery = spool / ('delivery-' + key)
    delivery.mkdir(mode=0o700)
    (delivery / 'alert.json').write_bytes(raw)
    (delivery / 'plan.json').write_bytes(plan)
    native = tmp_path / 'native'
    native.write_text(f'#!{sys.executable}\n' + '''import json, pathlib, sys
assert sys.argv[1] == 'plan-alert'
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
if json.loads(pathlib.Path(args['--file']).read_bytes())['status'] != 'firing': sys.exit(3)
assert args['--out'] == '-'
print('canonical plan')
''')
    native.chmod(0o700)
    if fault == 'late': resolved['alerts'][0]['startsAt'] = '2026-01-01T00:00:00Z'
    if fault == 'changed-firing': (delivery / 'alert.json').write_bytes(b'changed')
    body = json.dumps(resolved).encode()
    if fault == 'duplicate-json': body = body.replace(b'"status": "resolved"', b'"status": "resolved", "status": "resolved"', 1)
    before = {p.name: p.read_bytes() for p in delivery.iterdir()}
    opts = {} if fault == 'default' else {'resolution': (delivery, journal)}
    with alert_webhook.make_server(0, spool, native, 'test-token', *target.values(), **opts) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, receipt = post(server, body, 'wrong' if fault == 'wrong-token' else 'test-token')
            if fault is None:
                assert status == 202 and receipt['journal_status'] == 'RECORDED'
                assert receipt['status'] == 'RESOLUTION_NOTIFICATION_MATCHED'
                assert receipt['transport_peer_authenticated'] is False
                assert all(receipt[k] is False for k in ('source_authenticated', 'root_cause_verified',
                           'recovery_verified', 'execution_authorized', 'retry_authorized', 'investigation_started'))
                repeat, replay = post(server, body)
                assert repeat == 200 and replay == {**receipt, 'journal_status': 'REUSED'}
                (stored,) = journal.iterdir()
                assert (stored / 'resolved.json').read_bytes() == body
                assert (stored / 'firing.json').read_bytes() == raw
            else:
                assert status == {'late': 422, 'wrong-token': 401, 'changed-firing': 503,
                                  'default': 422, 'duplicate-json': 422}[fault]
                assert not list(journal.iterdir())
        finally:
            server.shutdown()
            thread.join(5)
    assert {p.name: p.read_bytes() for p in delivery.iterdir()} == before
