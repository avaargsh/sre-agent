"""Review a frozen v4 parent and pinned events; parent replay boundary is a double."""
import hashlib
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

DEMO = Path(__file__).resolve().parents[1] / 'demo/go-observe'


def raw(value):
    return (json.dumps(value, sort_keys=True) + '\n').encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize('backend', ['double', 'native'])
@pytest.mark.parametrize('fault', [None, 'parent-v3', 'parent-replay', 'changed-report', 'wrong-pin',
                                  'wrong-pod', 'native-event', 'parent-drift', 'event-drift', 'extra'])
def test_supplement(tmp_path, monkeypatch, fault, backend):
    if backend == 'native' and not os.environ.get('SRE_ALERT_WEBHOOK_CLI'):
        pytest.skip('requires built native Event verifier')
    monkeypatch.syspath_prepend(str(DEMO))
    import render_alert_event_report as module
    flags = dict(source_authenticated=False, root_cause_verified=False, recovery_verified=False,
                 execution_authorized=False)
    delivery = 'b'*64
    parent = {'schema_version': 'sre.alert-topology-report/v3', 'status': 'STRUCTURALLY_LINKED',
              'incident_id': 'alert-test', 'delivery_sha256': delivery, 'parent_bundle_sha256': 'a'*64,
              'candidate': {'supplied_status': 'unverified'}, 'service': {'namespace': 'demo'},
              'pods': [{'pod_uid': 'p1', 'pod_name': 'one'}], 'independently_verified': False, **flags}
    root = tmp_path / ('delivery-' + delivery)
    root.mkdir(mode=0o700)
    (root / 'topology-report.json').write_bytes(raw(parent))
    (root / 'evidence.json').write_bytes(b'parent evidence')
    receipt = {'schema_version': 'sre.alert-worker/v3' if fault == 'parent-v3' else 'sre.alert-worker/v4',
               'delivery_sha256': delivery, 'status': 'REVIEWED', 'files': {}, **flags}
    (root / 'receipt.json').write_bytes(raw(receipt))
    def parent_replay(args):
        assert args.worker_result != root and args.worker_result.name == root.name
        assert (args.worker_result / 'evidence.json').read_bytes() == b'parent evidence'
        assert args.ownership is None and args.change_timeline is None
        if fault == 'parent-replay': raise ValueError('native parent rejected')
        return {**parent, 'ready_endpoints': 5} if fault == 'changed-report' else parent
    monkeypatch.setitem(sys.modules, 'render_alert_topology_report', SimpleNamespace(
        WORKER_LIMITS={'topology-report.json': 1 << 20, 'evidence.json': 16 << 20},
        render=parent_replay, encode=raw))
    events = tmp_path / 'events'
    events.mkdir(mode=0o700)
    source = raw({'apiVersion': 'v1', 'kind': 'EventList', 'metadata': {'resourceVersion': '7'},
                  'items': [{'metadata': {'uid': 'e1', 'namespace': 'demo'},
                             'involvedObject': {'apiVersion': 'v1', 'kind': 'Pod', 'namespace': 'demo',
                                                'name': 'one', 'uid': 'p1'},
                             'type': 'Warning', 'reason': 'Unhealthy', 'message': 'private message'}]})
    event = {'schema_version': 'sre.pod-events/v1', 'target': {'Namespace': 'demo', 'Name': 'one', 'UID': 'p1'},
             'resource_version': '7', 'raw_sha256': sha(source), 'events': [{'uid': 'e1', 'type': 'Warning', 'reason': 'Unhealthy'}],
             'source_authenticated': False}
    if fault == 'native-event': event['events'][0]['reason'] = 'BackOff'
    (events / 'pod-0.raw.json').write_bytes(source)
    (events / 'pod-0.report.json').write_bytes(raw(event))
    pins = {'schema_version': 'sre.alert-event-pins/v1', 'namespace': 'demo', 'incident_id': 'alert-test',
            'delivery_sha256': delivery, 'parent_bundle_sha256': 'a'*64,
            'pods': [{'uid': 'p2' if fault == 'wrong-pod' else 'p1', 'name': 'one', 'raw_sha256': sha(source)}]}
    pinfile = tmp_path / 'pins.json'
    pinfile.write_bytes(raw(pins))
    native = tmp_path / 'native'
    native.write_text(f'#!{sys.executable}\nFAULT={fault!r}\n' + '''import sys
assert sys.argv[1] == 'verify-events-report'
sys.stdin.buffer.read()
if FAULT == 'native-event': sys.exit(3)
print('STRUCTURALLY_LINKED')
''')
    native.chmod(0o700)
    if backend == 'native':
        native = Path(os.environ['SRE_ALERT_WEBHOOK_CLI']).resolve()
    if fault == 'extra': (root / 'extra').write_bytes(b'unknown')
    review = module.review_events
    def drift(*args):
        result = review(*args)
        if fault == 'parent-drift': (root / 'evidence.json').write_bytes(b'changed')
        if fault == 'event-drift': (events / 'pod-0.raw.json').write_bytes(b'changed')
        return result
    monkeypatch.setattr(module, 'review_events', drift)
    args = SimpleNamespace(worker_result=root, native_cli=native, namespace='demo', cluster='lab', deployment='checkout',
                           expected_query='up', service='svc', service_uid='svc-uid', expected_target_port=8080,
                           expected_selector='app=checkout', event_dir=events, event_pins=pinfile,
                           event_pins_sha256='0'*64 if fault == 'wrong-pin' else sha(pinfile.read_bytes()))
    before = {p: p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()}
    if fault is None:
        result = module.render(args)
        assert result['schema_version'] == 'sre.alert-event-supplement/v1'
        assert result['topology_report'] == parent
        assert result['worker_receipt_sha256'] == sha(before[root / 'receipt.json'])
        assert result['topology_report_sha256'] == sha(before[root / 'topology-report.json'])
        assert result['event_evidence']['warning_event_count'] == 1
        assert result['files']['events/pod-0.raw.json'] == sha(source)
        assert all(result[k] is False for k in flags)
        assert result['event_freshness_verified'] is False and 'private message' not in json.dumps(result)
    else:
        with pytest.raises((ValueError, OSError)):
            module.render(args)
    if fault not in ('parent-drift', 'event-drift'):
        assert {p: p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()} == before
