"""Supplemental RCA projection; native offline verifier is a test double."""
import copy
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

DEMO = Path(__file__).resolve().parents[1] / 'demo/go-observe'
sys.path.insert(0, str(DEMO))
import verify_alert_rca
sys.path.remove(str(DEMO))


def raw(value):
    return (json.dumps(value, sort_keys=True) + '\n').encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def make_case(tmp_path, fault):
    flags = dict(source_authenticated=False, root_cause_verified=False, recovery_verified=False,
                 execution_authorized=False)
    alert, plan = b'original alert\n', b'frozen plan\n'
    delivery = sha((sha(alert) + ':' + sha(plan)).encode())
    root = tmp_path / ('delivery-' + delivery)
    root.mkdir()
    incident = {'incident_id': 'alert-test', 'summary': 'test', 'severity': 'sev2'}
    attrs = {'generation': '1', 'observed_generation': '1', 'desired_replicas': '1', 'ready_replicas': '0',
             'pods_json': '[{"uid":"pod-uid","name":"pod-a","phase":"Running"}]', 'namespace': 'demo',
             'deployment': 'checkout', 'uid': 'dep-uid', 'resource_version': '10',
             'observed_at': '2026-12-03T00:00:00Z'}
    bundle = {'incident': incident, 'evidence': [{'evidence_id': 'k', 'source': 'kubernetes', 'attributes': attrs},
              {'evidence_id': 'p', 'source': 'prometheus'}], 'hypotheses': [], 'metadata': {'bundle_sha256': 'a'*64}}
    review = dict(schema_version='sre.alert-evidence-review/v1', status='STRUCTURALLY_LINKED', incident_id='alert-test',
                  canonical_bundle_sha256='a'*64, evidence_count=2, raw_alert_sha256=sha(alert), plan_file_sha256=sha(plan),
                  source_authenticated=False, authorizes_execution=False, root_cause_verified=False, recovery_verified=False)
    report = dict(schema_version='rca-report/v1', incident=incident, evidence=copy.deepcopy(bundle['evidence']),
                  hypotheses=verify_alert_rca.expected_projection(bundle, verify_alert_rca.FOLLOWUP_WORKER),
                  duplicate_evidence_ids=[], independently_verified=False, execution_authorized=False)
    if fault == 'rca-promotion': report['hypotheses'][0]['supplied_status'] = 'supported'
    followup = dict(schema_version='sre.alert-readiness-followup/v1', status='OBSERVED', incident_id='alert-test',
                    parent_bundle_sha256='a'*64, parent_evidence_id='k', namespace='demo', deployment='checkout',
                    deployment_uid='dep-uid', deployment_resource_version='10', pod_list_resource_version='12',
                    observed_at='2026-12-03T00:00:01Z', pods=[{'uid': 'pod-uid', 'name': 'pod-a', 'phase': 'Running',
                    'resource_version': '11', 'ready_condition': 'False'}], **flags)
    files = {'alert.json': alert, 'plan.json': plan, 'evidence.json': raw(bundle), 'review.json': raw(review),
             'rca.json': raw(report), 'readiness-followup.json': raw(followup)}
    receipt = dict(schema_version='sre.alert-worker/v3', status='REVIEWED', delivery_sha256=delivery,
                   files={name: sha(data) for name, data in files.items()}, **flags)
    if fault == 'worker-digest': receipt['files']['rca.json'] = '0'*64
    if fault == 'worker-authority': receipt['execution_authorized'] = True
    for name, data in {**files, 'receipt.json': raw(receipt)}.items(): (root / name).write_bytes(data)
    ownership = dict(schema_version='sre.alert-ownership-followup/v1', status='LINKED', incident_id='alert-test',
                     parent_bundle_sha256='a'*64, readiness_sha256=sha(files['readiness-followup.json']),
                     observed_at='2026-12-03T00:00:02Z', chains=[{'deployment': {'uid': 'dep-uid', 'name': 'checkout',
                     'resource_version': '10'}, 'replica_set': {'uid': 'rs-uid', 'name': 'checkout-rs'},
                     'pod': {'uid': 'pod-uid', 'name': 'pod-a', 'resource_version': '11'}}], **flags)
    change_options = []
    if fault in ('timeline', 'timeline-bad', 'timeline-partial'):
        dep = {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': 'checkout', 'namespace': 'demo',
               'uid': 'dep-uid', 'resourceVersion': '10', 'generation': 1}, 'status': {'observedGeneration': 1}}
        rs = {'metadata': {'uid': 'rs-uid', 'name': 'checkout-rs', 'namespace': 'demo', 'resourceVersion': '9',
              'creationTimestamp': '2026-12-03T00:00:00Z', 'annotations': {'deployment.kubernetes.io/revision': '1'},
              'ownerReferences': [{'apiVersion': 'apps/v1', 'kind': 'Deployment', 'name': 'checkout', 'uid': 'dep-uid', 'controller': True}]},
              'spec': {'replicas': 1}}
        listing = {'kind': 'ReplicaSetList', 'apiVersion': 'apps/v1', 'metadata': {'resourceVersion': '13'}, 'items': [rs]}
        def source(path, obj):
            data = raw(obj)
            return {'endpoint': '/apis/apps/v1/namespaces/demo/' + path, 'response_sha256': sha(data),
                    'raw_response_base64': base64.b64encode(data).decode()}
        ownership['chains'][0]['deployment']['sha256'] = sha(raw(dep))
        ownership['chains'][0]['replica_set']['resource_version'] = '9'
        start, end = '2026-12-03T00:00:00Z', '2026-12-03T00:00:03Z'
        change = {'schema_version': 'sre.change-timeline/v1', 'status': 'OBSERVED', 'relationship': 'TIME_OVERLAP_ONLY',
                  'explanation': 'ReplicaSet creation timestamps are observations, not evidence that this change caused or resolved an incident; RCA remains UNVERIFIED.',
                  'namespace': 'demo', 'deployment': 'checkout', 'deployment_uid': 'dep-uid', 'generation': 1, 'resource_version': '10',
                  'collected_at': '2026-12-03T00:00:04Z', 'window_start': start, 'window_end': end,
                  'sources': [source('deployments/checkout', dep), source('replicasets', listing), source('deployments/checkout', dep)],
                  'revisions': [{'uid': 'rs-uid', 'name': 'checkout-rs', 'revision': '1', 'created_at': start, 'resource_version': '9', 'replicas': 1}]}
        if fault == 'timeline-bad': change['relationship'] = 'NO_REVISION_CREATED_IN_WINDOW'
        change_file = tmp_path / 'change.json'
        change_file.write_bytes(raw(change))
        change_options = ['--change-timeline', str(change_file)]
        if fault != 'timeline-partial': change_options += ['--change-window-start', start, '--change-window-end', end]
    op = tmp_path / 'ownership.json'
    op.write_bytes(raw(ownership))
    topology = dict(schema_version='sre.alert-service-topology/v1', status='LINKED', incident_id='alert-test',
                    parent_bundle_sha256='a'*64, ownership_sha256=sha(op.read_bytes()),
                    target={'namespace': 'demo', 'name': 'svc', 'uid': 'svc-uid'}, expected_target_port=8080,
                    expected_selector={'app': 'checkout'}, observed_at='2026-12-03T00:00:03Z', ready_endpoints=0,
                    links=[{'pod_uid': 'pod-uid', 'pod_name': 'pod-a', 'pod_resource_version': '11',
                            'slice_name': 'slice-a', 'slice_uid': 'slice-uid', 'ready': False}], **flags)
    if fault == 'ownership-digest': topology['ownership_sha256'] = '0'*64
    if fault == 'endpoint-uid': topology['links'][0]['pod_uid'] = 'other'
    if fault == 'endpoint-ready': topology['links'][0]['ready'] = True
    if fault == 'counter-type': topology['ready_endpoints'] = False
    tp = tmp_path / 'service-topology.json'
    tp.write_bytes(raw(topology))
    return root, delivery, files, op, tp, flags, change_options


@pytest.mark.parametrize('fault', [None, 'worker-digest', 'worker-authority', 'rca-promotion',
                                  'native-review', 'native-topology', 'ownership-digest',
                                  'endpoint-uid', 'endpoint-ready', 'counter-type', 'timeline', 'timeline-bad', 'timeline-partial'])
def test_report(tmp_path, fault):
    root, delivery, files, op, tp, flags, change_options = make_case(tmp_path, fault)
    # The native command double deliberately echoes captured bytes, except
    # injected failures. Local binding/projection still runs real code.
    native = tmp_path / 'native'
    native.write_text(f'#!{sys.executable}\nFAULT = {fault!r}\nREVIEW = {files["review.json"]!r}\n' + '''import pathlib, sys
cmd = sys.argv[1]
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
if cmd == 'verify-alert-evidence':
    if FAULT == 'native-review': sys.exit(3)
    sys.stdout.buffer.write(REVIEW)
elif cmd == 'verify-alert-service-topology':
    assert args['--service'] == 'svc' and args['--service-uid'] == 'svc-uid'
    assert args['--expected-target-port'] == '8080' and args['--expected-selector'] == 'app=checkout'
    if FAULT == 'native-topology': sys.exit(3)
    sys.stdout.buffer.write(pathlib.Path(args['--service-topology']).read_bytes())
else: sys.exit(2)
''')
    native.chmod(0o700)
    before = {p: p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()}
    run = subprocess.run([sys.executable, str(DEMO / 'render_alert_topology_report.py'), '--worker-result', str(root),
                          '--ownership', str(op), '--service-topology', str(tp), '--native-cli', str(native),
                          '--cluster', 'lab', '--namespace', 'demo', '--deployment', 'checkout',
                          '--expected-query', 'up', '--service', 'svc', '--service-uid', 'svc-uid',
                          '--expected-target-port', '8080', '--expected-selector', 'app=checkout', *change_options], capture_output=True, timeout=10)
    assert {p: p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()} == before
    if fault in (None, 'timeline'):
        assert run.returncode == 0, run.stderr
        result = json.loads(run.stdout)
        assert result['status'] == 'STRUCTURALLY_LINKED' and result['delivery_sha256'] == delivery
        assert result['candidate']['supplied_status'] == 'unverified'
        assert result['ready_endpoints'] == 0 and result['pods'][0]['endpoint_ready'] is False
        assert result['pods'][0]['replica_set_uid'] == 'rs-uid'
        assert all(result[k] is False for k in flags)
        assert result['files']['ownership.json'] == sha(op.read_bytes())
        if fault == 'timeline':
            assert result['schema_version'] == 'sre.alert-topology-report/v2'
            assert result['files']['change-timeline.json'] == sha((tmp_path / 'change.json').read_bytes())
            assert result['change_timeline']['relationship'] == 'TIME_OVERLAP_ONLY'
            assert result['change_timeline']['root_cause_verified'] is False
        else:
            assert result['schema_version'] == 'sre.alert-topology-report/v1' and 'change_timeline' not in result
    else:
        assert run.returncode == 3 and not run.stdout, (run.stdout, run.stderr)


@pytest.mark.parametrize('fault', [None, 'partial-profile', 'profile-without-opt-in', 'ownership-denied',
                                  'ownership-replay', 'service-denied', 'native-topology',
                                  'ownership-digest', 'endpoint-uid', 'endpoint-ready', 'counter-type',
                                  'changed-readiness', 'changed-review'])
def test_worker_topology(tmp_path, fault):
    root, delivery, files, op, tp, flags, change_options = make_case(tmp_path, fault)
    spool, results = tmp_path / 'spool', tmp_path / 'results'
    for folder in (spool, results):
        folder.mkdir(mode=0o700)
    incoming = spool / root.name
    incoming.mkdir(mode=0o700)
    for name in ('alert.json', 'plan.json'):
        (incoming / name).write_bytes(files[name])
    native = tmp_path / 'worker-native'
    data = {**files, 'ownership.json': op.read_bytes(), 'service-topology.json': tp.read_bytes()}
    native.write_text(f'#!{sys.executable}\nFAULT = {fault!r}\nDATA = {data!r}\n' + """import pathlib, sys
cmd = sys.argv[1]
args = dict(zip(sys.argv[2::2], sys.argv[3::2])) if cmd != 'render-rca' else {}
if cmd == 'investigate-alert':
    pathlib.Path(args['--out']).write_bytes(DATA['evidence.json'])
elif cmd == 'verify-alert-evidence':
    sys.stdout.buffer.write(DATA['review.json'])
elif cmd == 'render-rca':
    sys.stdout.buffer.write(DATA['rca.json'])
elif cmd == 'followup-alert-readiness':
    sys.stdout.buffer.write(DATA['readiness-followup.json'])
elif cmd == 'verify-alert-readiness-followup':
    sys.stdout.buffer.write(DATA['readiness-followup.json'])
elif cmd == 'followup-alert-ownership':
    if FAULT == 'ownership-denied': sys.exit(3)
    sys.stdout.buffer.write(DATA['ownership.json'])
elif cmd == 'verify-alert-ownership-followup':
    if FAULT == 'ownership-replay': sys.exit(3)
    sys.stdout.buffer.write(DATA['ownership.json'])
elif cmd == 'followup-alert-service':
    assert args['--service'] == 'svc' and args['--service-uid'] == 'svc-uid'
    assert args['--expected-target-port'] == '8080' and args['--expected-selector'] == 'app=checkout'
    if FAULT == 'service-denied': sys.exit(3)
    if FAULT == 'changed-readiness': pathlib.Path(args['--followup']).write_bytes(b'changed')
    if FAULT == 'changed-review': pathlib.Path('review.json').write_bytes(b'changed')
    sys.stdout.buffer.write(DATA['service-topology.json'])
elif cmd == 'verify-alert-service-topology':
    if FAULT == 'native-topology': sys.exit(3)
    sys.stdout.buffer.write(pathlib.Path(args['--service-topology']).read_bytes())
else: sys.exit(2)
""")
    native.chmod(0o700)
    scope = ['--cluster', 'lab', '--namespace', 'demo', '--deployment', 'checkout']
    selection = ['--service', 'svc', '--service-uid', 'svc-uid', '--expected-target-port', '8080',
                 '--expected-selector', 'app=checkout']
    worker = [sys.executable, str(DEMO / 'alert_worker.py'), '--delivery', str(incoming), '--results', str(results),
              '--native-cli', str(native), '--rca-cli', str(native), *scope, '--kube-api', 'http://localhost:1',
              '--prometheus', 'http://localhost:2', '--query', 'up']
    if fault != 'profile-without-opt-in':
        worker += ['--topology-followup']
    worker += selection[:-2] if fault == 'partial-profile' else selection
    run = subprocess.run(worker, capture_output=True, timeout=15)
    dest = results / root.name
    claim = results / ('.claim-' + delivery)
    status = [sys.executable, str(DEMO / 'alert_status.py'), '--delivery', str(incoming), '--results', str(results)]
    if fault:
        assert run.returncode == 3 and not run.stdout and not dest.exists()
        expected = 'PENDING' if fault in ('partial-profile', 'profile-without-opt-in') else 'HOLD'
        assert claim.exists() == (expected == 'HOLD')
        assert json.loads(subprocess.check_output(status, timeout=10))['status'] == expected
        return
    assert run.returncode == 0, run.stderr
    receipt = json.loads(run.stdout)
    assert receipt['schema_version'] == 'sre.alert-worker/v4' and not claim.exists()
    assert receipt['files'] == {p.name: sha(p.read_bytes()) for p in dest.iterdir() if p.name != 'receipt.json'}
    assert set(receipt['files']) == {*data, 'topology-report.json'}
    assert all(receipt[flag] is False for flag in flags)
    assert (dest / 'rca.json').read_bytes() == data['rca.json']
    report = json.loads((dest / 'topology-report.json').read_bytes())
    assert report['schema_version'] == 'sre.alert-topology-report/v3'
    assert report['files'] == {name: sha(content) for name, content in data.items()}
    assert report['candidate']['supplied_status'] == 'unverified'
    assert json.loads(subprocess.check_output(status, timeout=10))['status'] == 'REVIEWED'
    offline = [sys.executable, str(DEMO / 'render_alert_topology_report.py'), '--worker-result', str(dest),
               '--native-cli', str(native), *scope, '--expected-query', 'up', *selection]
    assert subprocess.check_output(offline, timeout=10) == (dest / 'topology-report.json').read_bytes()
    assert subprocess.run([*offline, '--change-timeline', str(op), '--change-window-start',
                           '2026-12-03T00:00:00Z', '--change-window-end', '2026-12-03T00:00:01Z'],
                          capture_output=True, timeout=10).returncode == 3
    assert subprocess.run(worker, capture_output=True, timeout=10).returncode == 3
    # A rehashed but promoted/misjoined summary is not a reviewed result.
    report['pods'][0]['endpoint_ready'] = True
    modified = raw(report)
    (dest / 'topology-report.json').write_bytes(modified)
    receipt['files']['topology-report.json'] = sha(modified)
    (dest / 'receipt.json').write_bytes(raw(receipt))
    result = subprocess.run(status, capture_output=True, timeout=10)
    assert result.returncode == 3 and json.loads(result.stdout)['status'] == 'UNKNOWN'
    assert subprocess.run(offline, capture_output=True, timeout=10).returncode == 3
