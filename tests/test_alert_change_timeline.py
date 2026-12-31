"""Replay raw collect-changes snapshots against a pinned multi-round parent."""
import base64
import copy
import json
from pathlib import Path
import sys

import pytest

DEMO = Path(__file__).resolve().parents[1] / 'demo/go-observe'
sys.path.insert(0, str(DEMO))
from alert_resolution import sha
sys.path.remove(str(DEMO))


def raw(obj):
    return json.dumps(obj, sort_keys=True).encode()


def fixture():
    dep = {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {
        'name': 'checkout', 'namespace': 'demo', 'uid': 'dep', 'resourceVersion': '10', 'generation': 2},
        'status': {'observedGeneration': 2}}
    rs = {'metadata': {'name': 'checkout-rs', 'namespace': 'demo', 'uid': 'rs', 'resourceVersion': '11',
          'creationTimestamp': '2026-12-03T00:00:00.000000001Z',
          'annotations': {'deployment.kubernetes.io/revision': '2'},
          'ownerReferences': [{'apiVersion': 'apps/v1', 'kind': 'Deployment', 'name': 'checkout', 'uid': 'dep', 'controller': True}]},
          'spec': {'replicas': 1}}
    listing = {'apiVersion': 'apps/v1', 'kind': 'ReplicaSetList', 'metadata': {'resourceVersion': '12'}, 'items': [rs]}
    def source(path, obj):
        data = raw(obj)
        return {'endpoint': path, 'response_sha256': sha(data), 'raw_response_base64': base64.b64encode(data).decode()}
    base = '/apis/apps/v1/namespaces/demo/'
    start, end = '2026-12-03T00:00:00Z', '2026-12-03T00:00:03Z'
    timeline = {'schema_version': 'sre.change-timeline/v1', 'status': 'OBSERVED', 'relationship': 'TIME_OVERLAP_ONLY',
                'explanation': 'ReplicaSet creation timestamps are observations, not evidence that this change caused or resolved an incident; RCA remains UNVERIFIED.',
                'namespace': 'demo', 'deployment': 'checkout', 'deployment_uid': 'dep', 'generation': 2, 'resource_version': '10',
                'collected_at': '2026-12-03T00:00:04Z', 'window_start': start, 'window_end': end,
                'revisions': [{'uid': 'rs', 'name': 'checkout-rs', 'revision': '2', 'created_at': rs['metadata']['creationTimestamp'], 'resource_version': '11', 'replicas': 1}],
                'sources': [source(base+'deployments/checkout', dep), source(base+'replicasets', listing), source(base+'deployments/checkout', dep)]}
    attrs = {'namespace': 'demo', 'deployment': 'checkout', 'uid': 'dep', 'resource_version': '10', 'generation': '2', 'observed_at': '2026-12-03T00:00:01Z'}
    ownership = {'chains': [{'deployment': {'sha256': sha(raw(dep))}, 'replica_set': {'uid': 'rs', 'name': 'checkout-rs', 'resource_version': '11'}}]}
    topology = {'observed_at': '2026-12-03T00:00:03Z'}
    return timeline, attrs, ownership, topology, start, end, listing, source


@pytest.mark.parametrize('mode', ['overlap', 'no-overlap', 'digest', 'repinned-revision', 'repinned-owner', 'pagination', 'window', 'drift', 'stale', 'bool-count'])
def test_replay(mode, monkeypatch):
    monkeypatch.syspath_prepend(str(DEMO))
    from alert_change_timeline import verify_timeline
    timeline, attrs, ownership, topology, start, end, listing, source = fixture()
    if mode == 'no-overlap':
        start = timeline['window_start'] = '2026-12-03T00:00:01Z'
        timeline['relationship'] = 'NO_REVISION_CREATED_IN_WINDOW'
    elif mode == 'digest': timeline['sources'][1]['response_sha256'] = '0'*64
    elif mode == 'repinned-revision':
        listing['items'][0]['metadata']['annotations']['deployment.kubernetes.io/revision'] = '3'
        timeline['sources'][1] = source(timeline['sources'][1]['endpoint'], listing)
    elif mode == 'repinned-owner':
        listing['items'][0]['metadata']['ownerReferences'][0]['uid'] = 'another'
        timeline['sources'][1] = source(timeline['sources'][1]['endpoint'], listing)
    elif mode == 'pagination':
        listing['metadata']['continue'] = 'next'
        timeline['sources'][1] = source(timeline['sources'][1]['endpoint'], listing)
    elif mode == 'window': timeline['window_start'] = '2026-12-02T23:59:59Z'
    elif mode == 'drift': timeline['resource_version'] = '99'
    elif mode == 'stale': timeline['collected_at'] = '2026-12-03T00:02:01.000000001Z'
    elif mode == 'bool-count': timeline['revisions'][0]['replicas'] = True
    before = copy.deepcopy(timeline)
    if mode in ('overlap', 'no-overlap'):
        result = verify_timeline(timeline, attrs, ownership, topology, start, end)
        assert result['relationship'] == timeline['relationship']
        assert result['revision_count'] == 1 and result['overlapping_revision_count'] == (mode == 'overlap')
        assert result['root_cause_verified'] is False
        assert 'sources' not in result
    else:
        with pytest.raises(ValueError):
            verify_timeline(timeline, attrs, ownership, topology, start, end)
    assert timeline == before
