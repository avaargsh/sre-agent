"""Separate wrong-port Kind lab: capture and replay without changing old manifests."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

from wrong_port_event import canonical, decode, read_bytes
from wrong_port_event_capture import capture as capture_events, replay as replay_events, run
from wrong_port_witness import PHASES, inspect_phase, require, verify

NS = 'golden-demo'
API = '/api/v1/namespaces/' + NS
APPS = '/apis/apps/v1/namespaces/' + NS
SLICES = '/apis/discovery.k8s.io/v1/namespaces/' + NS + '/endpointslices'
QUERY = {'labelSelector': 'kubernetes.io/service-name=checkout-api', 'limit': '129'}
FILES = {'deployment.json', 'replicaset.json', 'pods.json', 'service.json', 'endpointslices.json', 'probes.json'}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load(path):
    return decode(read_bytes(path))


def phase(root, name):
    allowed = [FILES]
    if name == 'during':
        allowed += [FILES | {'observer-capture.json'}, FILES | {'observer-capture.json', 'events'}]
    require(not root.is_symlink() and set(p.name for p in root.iterdir()) in allowed, 'wrong phase inventory')
    data = {key: load(root / (key + '.json')) for key in ('deployment', 'replicaset', 'service', 'endpointslices')}
    pods = load(root / 'pods.json')
    meta = pods['metadata']
    require(pods['kind'] == 'PodList' and pods['apiVersion'] == 'v1' and
            type(meta['resourceVersion']) is str and meta['resourceVersion'] not in ('', '0') and
            meta.get('continue', '') == '' and type(meta.get('remainingItemCount', 0)) is int and
            meta.get('remainingItemCount', 0) == 0 and len(pods['items']) == 1, 'expected complete single-Pod list')
    data['pod'] = pods['items'][0]
    probes = load(root / 'probes.json')
    require(set(probes) == {'direct_probes', 'service_probes'}, 'wrong probe inventory')
    data.update(probes)
    inspect_phase(data, name)
    return data


def stable_pod(listed, fetched):
    # List items omit TypeMeta in the Kubernetes JSON representation. The
    # independent GET must supply it. Only absent TypeMeta on the list item
    # is normalized; every other field (including RV/status/spec) is exact.
    require(type(listed) is dict and type(fetched) is dict, 'invalid Pod source')
    expected = dict(listed)
    for key, value in (('kind', 'Pod'), ('apiVersion', 'v1')):
        require(fetched.get(key) == value and expected.get(key, value) == value,
                'invalid Pod TypeMeta')
        expected[key] = value
    require(canonical(expected) == canonical(fetched), 'Pod changed during probes')


def source(raw):
    return {'response_sha256': sha(raw), 'raw_response_base64': base64.b64encode(raw).decode('ascii')}


def episode(root, data):
    result = {'schema_version': 'sre.endpoint-oracle/v1', 'episode_id': 'endpoint-wrong-port-001',
              'scenario': 'NO_READY_ENDPOINTS', 'namespace': NS, 'service': 'checkout-api',
              'service_uid': data['before']['service']['metadata']['uid'],
              'expected_target_port': 8080, 'expected_selector': {'app': 'checkout-api'}}
    for name in PHASES:
        result[name] = {'service': source(read_bytes(root / name / 'service.json')),
                        'endpoint_slices': source(read_bytes(root / name / 'endpointslices.json')),
                        'probes': data[name]['service_probes']}
    return result


def native_args(uid):
    return ['--namespace', NS, '--service', 'checkout-api', '--uid', uid,
            '--expected-target-port', '8080', '--expected-selector', 'app=checkout-api']


def observer_sources(raw, data):
    obj = json.loads(raw)
    sources = [base64.b64decode(obj[k], validate=True) for k in ('service_before_raw', 'endpoint_slices_raw', 'service_after_raw')]
    for observed, expected in zip(sources, (data['service'], data['endpointslices'], data['service'])):
        require(canonical(decode(observed)) == canonical(expected), 'observer and independent admin sources differ')
    require(sources[0] == sources[2], 'Service changed during native capture')
    return sources[:2]


def inventory(root):
    expected = {f'{p}/{f}' for p in PHASES for f in FILES} | {'during/observer-capture.json'} | {
        'during/events/' + f for f in ('observer.json', 'admin.json', 'native-report.json')}
    require(not root.is_symlink() and {p.name for p in root.iterdir()} in (set(PHASES), set(PHASES) | {'receipt.json'}), 'wrong lab inventory')
    for p in PHASES:
        directory = root / p
        require(not directory.is_symlink() and {f.name for f in directory.iterdir()} ==
                (FILES | {'observer-capture.json', 'events'} if p == 'during' else FILES), 'wrong phase inventory')
    event_dir = root / 'during/events'
    require(not event_dir.is_symlink() and {p.name for p in event_dir.iterdir()} ==
            {'observer.json', 'admin.json', 'native-report.json'}, 'wrong Event inventory')
    return {name: sha(read_bytes(root / name)) if name != 'during/observer-capture.json' else sha(read_capture(root / name)) for name in sorted(expected)}


def read_capture(path):
    # Small single-replica lab; keep the same bound as the collector.
    return read_bytes(path)


def review(root, native, runner=run):
    hashes = inventory(root)
    with tempfile.TemporaryDirectory(prefix='wrong-port-frozen-') as tmp:
        frozen = Path(tmp)
        for name, expected in hashes.items():
            raw = read_bytes(root / name)
            require(sha(raw) == expected, 'source changed before replay')
            dest = frozen / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        result = review_frozen(frozen, native, runner)
    require(inventory(root) == hashes, 'evidence changed during replay')
    if (root / 'receipt.json').exists() or (root / 'receipt.json').is_symlink():
        require(canonical(load(root / 'receipt.json')) == canonical(result), 'archived receipt differs')
    return result


def review_frozen(root, native, runner):
    hashes = inventory(root)
    data = {p: phase(root / p, p) for p in PHASES}
    result = verify(data)
    events = replay_events(data, root / 'during/events', native, runner)
    raw = read_capture(root / 'during/observer-capture.json')
    service, slices = observer_sources(raw, data['during'])
    uid = data['during']['service']['metadata']['uid']
    with tempfile.TemporaryDirectory(prefix='wrong-port-replay-') as tmp:
        work = Path(tmp)
        for name, payload in [('capture.json', raw), ('service.json', service), ('slices.json', slices),
                              ('episode.json', canonical(episode(root, data)).encode())]:
            (work / name).write_bytes(payload)
        receipt = runner([native, 'replay-service-endpoints', '--capture', str(work / 'capture.json'), '--sha256', sha(raw), *native_args(uid)])
        observed = decode(receipt)
        require(observed['status'] == 'REPLAYED' and observed['archive_sha256'] == sha(raw) and
                observed['classification'] == 'NO_READY_ENDPOINTS_OBSERVED' and type(observed['ready_endpoints']) is int and
                observed['ready_endpoints'] == 0 and all(observed[k] is False for k in
                ('source_authenticated', 'causality_verified', 'execution_authorized')), 'native replay did not establish zero ready endpoints')
        prediction = runner([native, 'diagnose-endpoints', '--observed-service', str(work / 'service.json'),
                             '--observed-endpointslices', str(work / 'slices.json'), '--expected-target-port', '8080',
                             '--expected-selector', 'app=checkout-api', '--out', '-'])
        (work / 'prediction.json').write_bytes(prediction)
        evaluation = runner([native, 'evaluate-endpoints', '--episode', str(work / 'episode.json'),
                             '--prediction', str(work / 'prediction.json')])
        verdict = decode(evaluation)
        require(verdict['verdict'] == 'MATCHED_INJECTED_OUTAGE' and verdict['production_causality_verified'] is False and
                verdict['episode_sha256'] == sha((work / 'episode.json').read_bytes()) and
                verdict['prediction_sha256'] == sha(prediction), 'native Oracle verdict or binding mismatch')
    require(inventory(root) == hashes, 'evidence changed during replay')
    result.update(schema_version='sre.wrong-port-lab/v1', source_sha256=hashes, event=events,
                  native_replay_sha256=sha(receipt), native_oracle_sha256=sha(evaluation), native_oracle_verdict=verdict['verdict'])
    return result


def probe(admin, host, port):
    cmd = ['kubectl', '--kubeconfig', admin, '-n', NS, '--request-timeout=10s', 'exec', 'wrong-port-client', '--',
           'sh', '-c', 'rc=0; code=$(curl --noproxy "*" -sS --connect-timeout 1 --max-time 3 -o /dev/null -w "%{http_code}" "$1") || rc=$?; printf "%s:%s\\n" "$rc" "$code"',
           'probe', f'http://{host}:{port}/healthz']
    answer = run(cmd).decode('ascii').strip()
    require(answer in ('0:200', '7:000', '28:000'), 'probe transport or HTTP response rejected')
    return tuple(map(int, answer.split(':')))


def collect_once(root, name, native, admin, proxy, api, ca, token):
    def get(path):
        return run(['kubectl', '--kubeconfig', admin, '--request-timeout=15s', 'get', '--raw', path])
    def save(name, raw):
        (root / (name + '.json')).write_bytes(raw)
        return decode(raw)
    save('deployment', get(APPS + '/deployments/checkout-api'))
    pods = save('pods', get(API + '/pods?labelSelector=app%3Dcheckout-api&limit=2'))
    require(len(pods['items']) == 1, 'rollout not yet converged')
    pod = pods['items'][0]
    refs = [r for r in pod['metadata']['ownerReferences'] if r.get('controller') is True and r['kind'] == 'ReplicaSet']
    require(len(refs) == 1, 'missing ReplicaSet')
    save('replicaset', get(APPS + '/replicasets/' + refs[0]['name']))
    svc = save('service', get(API + '/services/checkout-api'))
    query = dict(QUERY)
    if name == 'during':
        raw = run([native, 'capture-service-endpoints', *native_args(svc['metadata']['uid']), '--kube-api', proxy, '--timeout', '15s'])
        (root / 'observer-capture.json').write_bytes(raw)
        observed = json.loads(raw)['report']
        query.update(resourceVersion=observed['endpoint_slice_list_resource_version'], resourceVersionMatch='Exact')
    save('endpointslices', get(SLICES + '?' + urlencode(query)))
    uid, ip = pod['metadata']['uid'], pod['status']['podIP']
    direct = []
    for port in (8080, 18081):
        rc, code = probe(admin, ip, port)
        direct.append({'uid': uid, 'port': port, 'exit_code': rc, 'http_status': code})
    probes = [probe(admin, 'checkout-api', 8080)[1] for _ in range(3)]
    (root / 'probes.json').write_text(canonical({'direct_probes': direct, 'service_probes': probes}))
    data = phase(root, name)
    # Require stable workload/Service snapshots around the independent probes.
    for key, path in [('deployment', APPS + '/deployments/checkout-api'), ('pod', API + '/pods/' + pod['metadata']['name']),
                      ('service', API + '/services/checkout-api'), ('replicaset', APPS + '/replicasets/' + refs[0]['name'])]:
        fetched = decode(get(path))
        if key == 'pod':
            stable_pod(data[key], fetched)
        else:
            require(canonical(fetched) == canonical(data[key]), 'resource changed during probes')
    if name == 'during':
        observer_sources(raw, data)
        capture_events(data, root / 'events', native, api, ca, token, admin)


def collect(root, name, native, admin, proxy, api, ca, token):
    final = root / name
    require(not os.path.lexists(final), 'phase already exists')
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        with tempfile.TemporaryDirectory(prefix='.phase-', dir=root) as tmp:
            candidate = Path(tmp)
            try:
                collect_once(candidate, name, native, admin, proxy, api, ca, token)
            except (ValueError, KeyError, TypeError, IndexError, AttributeError, subprocess.SubprocessError):
                time.sleep(2)
                continue
            require(not os.path.lexists(final), 'phase already exists')
            candidate.rename(final)
            return
    raise ValueError('phase did not converge')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('collect', 'review'))
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--native', required=True)
    parser.add_argument('--phase', choices=PHASES)
    for arg in ('admin', 'proxy', 'api', 'ca', 'token'):
        parser.add_argument('--' + arg)
    args = parser.parse_args()
    try:
        if args.action == 'collect':
            require(all((args.phase, args.admin, args.proxy, args.api, args.ca, args.token)), 'missing collector config')
            collect(args.directory, args.phase, args.native, args.admin, args.proxy, args.api, args.ca, args.token)
        else:
            print(canonical(review(args.directory, args.native)))
        return 0
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RecursionError, subprocess.SubprocessError):
        print('UNKNOWN: wrong-port lab evidence rejected', file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main())
