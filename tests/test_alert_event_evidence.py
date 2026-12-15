"""Pod event evidence binds every reviewed Pod to independently pinned bytes."""
import copy
import hashlib
import json
from pathlib import Path
import sys

import pytest

DEMO = Path(__file__).resolve().parents[1] / 'demo/go-observe'


def raw(value):
    return (json.dumps(value, sort_keys=True) + '\n').encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize('fault', [None, 'empty', 'pin', 'missing', 'extra', 'wrong-pod', 'wrong-incident',
                                  'raw-changed', 'report-authority', 'native-reject', 'duplicate-event', 'alias'])
def test_event_evidence(tmp_path, monkeypatch, fault):
    monkeypatch.syspath_prepend(str(DEMO))
    from alert_event_evidence import review_events
    root = tmp_path / 'events'
    root.mkdir()
    pods = [{'uid': 'p1', 'name': 'one'}, {'uid': 'p2', 'name': 'two'}]
    pins = {'schema_version': 'sre.alert-event-pins/v1', 'namespace': 'demo', 'incident_id': 'alert-test',
            'delivery_sha256': 'b'*64, 'parent_bundle_sha256': 'a'*64, 'pods': []}
    for i, pod in enumerate(pods):
        target = {'Namespace': 'demo', 'Name': pod['name'], 'UID': pod['uid']}
        events = [] if fault == 'empty' else [{'uid': f'event-{i}', 'type': 'Warning', 'reason': 'Unhealthy'}]
        event_list = {'apiVersion': 'v1', 'kind': 'EventList', 'metadata': {'resourceVersion': '7'},
                      'items': [{'metadata': {'uid': e['uid'], 'namespace': 'demo'}, 'involvedObject': {
                         'apiVersion': 'v1', 'kind': 'Pod', 'namespace': 'demo', 'name': pod['name'], 'uid': pod['uid']},
                         'type': e['type'], 'reason': e['reason'], 'message': 'sensitive fixture'} for e in events]}
        data = raw(event_list)
        report = {'schema_version': 'sre.pod-events/v1', 'target': target, 'resource_version': '7',
                  'raw_sha256': sha(data), 'events': events, 'source_authenticated': False}
        pins['pods'].append({**pod, 'raw_sha256': sha(data)})
        if fault == 'report-authority' and i == 0: report['source_authenticated'] = True
        if fault == 'duplicate-event' and i == 1: report['events'] = [{'uid': 'event-0', 'type': 'Warning', 'reason': 'Unhealthy'}]
        if fault == 'alias' and i == 0: report['events'][0]['extra'] = 'forged'
        (root / f'pod-{i}.raw.json').write_bytes(data)
        (root / f'pod-{i}.report.json').write_bytes(raw(report))
    if fault == 'missing': (root / 'pod-1.report.json').unlink()
    if fault == 'extra': (root / 'extra').write_bytes(b'extra')
    if fault == 'wrong-pod': pins['pods'][0]['uid'] = 'replacement'
    if fault == 'wrong-incident': pins['incident_id'] = 'another'
    if fault == 'raw-changed': (root / 'pod-0.raw.json').write_bytes(b'changed')
    pin_file = tmp_path / 'pins.json'
    pin_file.write_bytes(raw(pins))
    pin = '0'*64 if fault == 'pin' else sha(pin_file.read_bytes())
    native = tmp_path / 'native'
    native.write_text(f'#!{sys.executable}\nFAULT = {fault!r}\n' + '''import hashlib, json, pathlib, sys
assert sys.argv[1] == 'verify-events-report'
a = dict(zip(sys.argv[2::2], sys.argv[3::2]))
data = sys.stdin.buffer.read()
report = json.loads(pathlib.Path(a['--report']).read_bytes())
assert hashlib.sha256(data).hexdigest() == a['--sha256']
assert report['target'] == {'Namespace': a['--namespace'], 'Name': a['--pod'], 'UID': a['--uid']}
if FAULT == 'native-reject': sys.exit(3)
print('STRUCTURALLY_LINKED')
''')
    native.chmod(0o700)
    before = {p: p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()}
    args = (root, pin_file, pin, 'demo', 'alert-test', 'b'*64, 'a'*64, pods, native)
    if fault in (None, 'empty'):
        result, files = review_events(*args)
        assert result['status'] == 'STRUCTURALLY_LINKED'
        assert result['event_freshness_verified'] is result['root_cause_verified'] is False
        assert len(result['pods']) == 2
        assert result['warning_event_count'] == (0 if fault == 'empty' else 2)
        assert 'sensitive fixture' not in json.dumps(result)
        assert files['event-pins.json'] == pin
    else:
        with pytest.raises((ValueError, OSError)):
            review_events(*args)
    assert {p: p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()} == before
