"""Offline preflight for a controlled single-replica Recreate rollout.

Input is operator-supplied evidence, not authenticated live execution.
"""
import copy
import hashlib
import json
import sys

PHASES = ('before', 'during', 'after')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value, expected):
    return type(value) is int and value == expected


def owner(obj, kind, uid):
    refs = [r for r in obj['metadata']['ownerReferences'] if r.get('controller') is True]
    require(len(refs) == 1 and refs[0]['kind'] == kind and refs[0]['uid'] == uid, 'wrong controller')


def template(value, port):
    result = copy.deepcopy(value)
    result['metadata']['labels'].pop('pod-template-hash', None)
    containers = result['spec']['containers']
    require(len(containers) == 1 and containers[0]['name'] == 'checkout', 'unexpected container')
    probe = containers[0]['readinessProbe']
    require(not any(k in probe for k in ('exec', 'tcpSocket', 'grpc')) and
            probe['httpGet']['path'] == '/healthz' and integer(probe['httpGet']['port'], port), 'wrong probe')
    require(not probe['httpGet'].get('host') and probe['httpGet'].get('scheme', 'HTTP') == 'HTTP', 'unexpected probe host or scheme')
    probe['httpGet']['port'] = 8080
    return result


def inspect_phase(data, phase):
    healthy = phase != 'during'
    port = 8080 if healthy else 18081
    dep, rs, pod, svc, slices = (data[k] for k in ('deployment', 'replicaset', 'pod', 'service', 'endpointslices'))
    generation = dep['metadata']['generation']
    require(type(generation) is int and generation > 0, 'bad generation')
    require(integer(dep['status']['observedGeneration'], generation) and
            integer(dep['spec']['replicas'], 1) and dep['spec']['strategy']['type'] == 'Recreate' and
            integer(dep['status']['replicas'], 1) and integer(dep['status']['updatedReplicas'], 1) and
            integer(dep['status'].get('readyReplicas', 0), int(healthy)), 'rollout not converged')
    baseline = template(dep['spec']['template'], port)
    require(template(rs['spec']['template'], port) == baseline, 'ReplicaSet template mismatch')
    owner(rs, 'Deployment', dep['metadata']['uid'])
    owner(pod, 'ReplicaSet', rs['metadata']['uid'])
    require(not pod['metadata'].get('deletionTimestamp') and pod['metadata']['namespace'] == 'golden-demo', 'wrong Pod')
    uid = pod['metadata']['uid']
    require(pod['spec']['containers'] == dep['spec']['template']['spec']['containers'], 'Pod container mismatch')
    status = pod['status']
    conditions = [c for c in status['conditions'] if c['type'] == 'Ready']
    require(status['phase'] == 'Running' and len(conditions) == 1 and
            conditions[0]['status'] == ('True' if healthy else 'False'), 'wrong Pod readiness')
    containers = status['containerStatuses']
    require(len(containers) == 1 and containers[0]['name'] == 'checkout' and
            containers[0]['ready'] is healthy and integer(containers[0]['restartCount'], 0) and
            isinstance(containers[0]['state'].get('running'), dict), 'container unhealthy or restarted')
    require(svc['spec']['selector'] == {'app': 'checkout-api'} and
            len(svc['spec']['ports']) == 1 and integer(svc['spec']['ports'][0]['port'], 8080) and
            integer(svc['spec']['ports'][0]['targetPort'], 8080), 'Service changed')
    require(not slices['metadata'].get('continue') and slices['metadata'].get('resourceVersion') not in (None, '', '0'), 'incomplete EndpointSlice list')
    endpoints = []
    for item in slices['items']:
        owner(item, 'Service', svc['metadata']['uid'])
        require(item['metadata']['labels']['kubernetes.io/service-name'] == 'checkout-api' and
                len(item['ports']) == 1 and integer(item['ports'][0]['port'], 8080), 'wrong slice')
        endpoints.extend(item['endpoints'])
    require(len(endpoints) == 1, 'unexpected endpoint count')
    endpoint = endpoints[0]
    target = {'kind': 'Pod', 'namespace': 'golden-demo', 'name': pod['metadata']['name'], 'uid': uid}
    require(all(endpoint['targetRef'].get(k) == v for k, v in target.items()), 'wrong endpoint target')
    require(endpoint['addresses'] == [status['podIP']] and endpoint['conditions']['ready'] is healthy and
            not endpoint['conditions'].get('terminating'), 'wrong endpoint state')
    expected = [{'uid': uid, 'port': 8080, 'exit_code': 0, 'http_status': 200},
                {'uid': uid, 'port': 18081, 'exit_code': 7, 'http_status': 0}]
    require(data['direct_probes'] == expected and data['service_probes'] == [200 if healthy else 0] * 3 and
            all(type(v) is int for row in data['direct_probes'] for k, v in row.items() if k != 'uid') and
            all(type(v) is int for v in data['service_probes']), 'probe contradiction')
    require(all(type(v) is str and v for v in (uid, dep['metadata']['uid'], rs['metadata']['uid'], svc['metadata']['uid'])), 'missing identity')
    return generation, uid, dep['metadata']['uid'], rs['metadata']['uid'], svc['metadata']['uid'], baseline, svc['spec']


def verify(data):
    try:
        require(set(data) == set(PHASES), 'missing or extra phase')
        before, during, after = [inspect_phase(data[p], p) for p in PHASES]
        require(before[0] < during[0] < after[0] and len({before[1], during[1], after[1]}) == 3,
                'expected separate reconciled Pod generations')
        require(before[3] != during[3] and during[3] != after[3], 'fault must use distinct ReplicaSet')
        for row in (during, after):
            require(row[2] == before[2] and row[4:] == before[4:], 'unexpected deployment, Service or template change')
        return {'verdict': 'MATCHED_WRONG_PORT_WITNESS', 'scope': 'offline_snapshot_consistency',
                'live_execution_authenticated': False, 'source_authenticated': False,
                'production_eligible': False, 'execution_authorized': False}
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise ValueError('malformed witness') from exc


def main():
    try:
        raw = sys.stdin.buffer.read((2 << 20) + 1)
        require(0 < len(raw) <= 2 << 20, 'invalid input size')
        def unique(pairs):
            obj = dict(pairs)
            require(len(obj) == len(pairs), 'duplicate key')
            return obj
        def invalid_constant(_):
            raise ValueError('invalid JSON constant')
        result = verify(json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant))
        result['input_sha256'] = hashlib.sha256(raw).hexdigest()
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, RecursionError, OSError):
        print('UNKNOWN: wrong-port witness rejected', file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main())
