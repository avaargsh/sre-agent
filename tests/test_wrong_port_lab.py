import json
from pathlib import Path
import pytest
from test_wrong_port_event import evidence
from wrong_port_lab import phase, episode


def write_phase(root, data):
    root.mkdir()
    for key in ('deployment', 'replicaset', 'service', 'endpointslices'):
        (root / (key + '.json')).write_text(json.dumps(data[key]))
    (root / 'pods.json').write_text(json.dumps({'kind': 'PodList', 'apiVersion': 'v1', 'metadata': {'resourceVersion': '1'}, 'items': [data['pod']]}))
    (root / 'probes.json').write_text(json.dumps({k: data[k] for k in ('direct_probes', 'service_probes')}))


def test_phase_and_episode(tmp_path):
    data, _, _ = evidence()
    for name, item in data.items():
        write_phase(tmp_path / name, item)
        assert phase(tmp_path / name, name) == item
    result = episode(tmp_path, data)
    assert result['scenario'] == 'NO_READY_ENDPOINTS'
    assert result['during']['probes'] == [0, 0, 0]
    assert result['service_uid'] == 'svc'


@pytest.mark.parametrize('fault', ['pagination', 'extra_pod', 'wrong_kind', 'wrong_name'])
def test_phase_rejects_bad_pod_list(tmp_path, fault):
    data, _, _ = evidence()
    write_phase(tmp_path / 'during', data['during'])
    path = tmp_path / 'during/pods.json'
    obj = json.loads(path.read_text())
    if fault == 'pagination': obj['metadata']['continue'] = 'next'
    elif fault == 'extra_pod': obj['items'].append(obj['items'][0])
    elif fault == 'wrong_kind': obj['kind'] = 'List'
    else: obj['items'][0]['metadata']['name'] = 'other'
    path.write_text(json.dumps(obj))
    with pytest.raises(ValueError): phase(tmp_path / 'during', 'during')


def test_native_synthetic_replay(tmp_path):
    import hashlib
    import os
    import subprocess
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    from wrong_port_lab import review, native_args
    from wrong_port_event_capture import run
    native = os.environ.get('SRE_WRONG_PORT_TEST_NATIVE')
    if not native:
        pytest.skip('set SRE_WRONG_PORT_TEST_NATIVE to a built Go CLI')
    data, event, admin = evidence()
    for name, item in data.items():
        item['service'].update(apiVersion='v1', kind='Service')
        item['service']['metadata'].update(name='checkout-api', namespace='golden-demo', resourceVersion='19')
        item['endpointslices'].update(apiVersion='discovery.k8s.io/v1', kind='EndpointSliceList')
        sl = item['endpointslices']['items'][0]
        sl.update(addressType='IPv4', kind='EndpointSlice')
        sl['metadata'].update(name='checkout-slice', namespace='golden-demo', uid='slice-' + name)
        sl['metadata']['labels']['endpointslice.kubernetes.io/managed-by'] = 'endpointslice-controller.k8s.io'
        sl['metadata']['ownerReferences'][0].update(apiVersion='v1', name='checkout-api')
        write_phase(tmp_path / name, item)
    during = tmp_path / 'during'
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            raw = (during / ('endpointslices.json' if '/endpointslices?' in self.path else 'service.json')).read_bytes()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(raw)
        def log_message(self, *_): pass
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        capture = run([native, 'capture-service-endpoints', *native_args('svc'), '--kube-api', f'http://127.0.0.1:{server.server_port}', '--timeout', '15s'])
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    (during / 'observer-capture.json').write_bytes(capture)
    events = during / 'events'
    events.mkdir()
    raw = json.dumps(event).encode()
    (events / 'observer.json').write_bytes(raw)
    (events / 'admin.json').write_bytes(raw)
    report = subprocess.run([native, 'replay-events', '--namespace', 'golden-demo', '--pod', 'during-pod', '--uid', 'during-pod', '--sha256', hashlib.sha256(raw).hexdigest()], input=raw, capture_output=True, check=True).stdout
    (events / 'native-report.json').write_bytes(report)
    result = review(tmp_path, native)
    assert result['native_oracle_verdict'] == 'MATCHED_INJECTED_OUTAGE'
    assert result['live_execution_authenticated'] is False
    (tmp_path / 'receipt.json').write_text(json.dumps(result))
    assert review(tmp_path, native) == result
    obj = json.loads((tmp_path / 'receipt.json').read_text())
    obj['live_execution_authenticated'] = True
    (tmp_path / 'receipt.json').write_text(json.dumps(obj))
    with pytest.raises(ValueError): review(tmp_path, native)


def test_stable_pod_accepts_only_list_typemeta_omission():
    from copy import deepcopy
    from wrong_port_lab import stable_pod
    data, _, _ = evidence()
    listed = data['during']['pod']
    fetched = deepcopy(listed)
    fetched.update(apiVersion='v1', kind='Pod')
    stable_pod(listed, fetched)
    stable_pod(fetched, fetched)
    for field, value in [('uid', 'other'), ('resourceVersion', '99')]:
        changed = deepcopy(fetched)
        changed['metadata'][field] = value
        with pytest.raises(ValueError): stable_pod(listed, changed)
    for kind, version in [('Service', 'v1'), ('Pod', 'v2'), ('', 'v1')]:
        changed = deepcopy(fetched)
        changed.update(kind=kind, apiVersion=version)
        with pytest.raises(ValueError): stable_pod(listed, changed)
    changed = deepcopy(fetched)
    changed['status']['conditions'][0]['status'] = 'True'
    with pytest.raises(ValueError): stable_pod(listed, changed)
    with pytest.raises(ValueError): stable_pod(listed, listed)
