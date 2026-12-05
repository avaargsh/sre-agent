"""Strict offline projection of existing collect-changes evidence; no causal verdict."""
import base64
import json
import re

from alert_resolution import decode, require, sha
from verify_alert_rca import utc_nanoseconds

EXPLANATION = ('ReplicaSet creation timestamps are observations, not evidence that this change '
               'caused or resolved an incident; RCA remains UNVERIFIED.')
MAX_TIMELINE = 9 << 20
SECOND = 10**9


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def nonempty(value):
    return type(value) is str and 0 < len(value.encode('utf-8')) <= 256 and value.strip() == value


def source(entry, endpoint):
    require(set(entry) == {'endpoint', 'response_sha256', 'raw_response_base64'} and entry['endpoint'] == endpoint)
    encoded = entry['raw_response_base64']
    require(type(encoded) is str and 0 < len(encoded) <= 4*((2**21+2)//3))
    raw = base64.b64decode(encoded, validate=True)
    require(0 < len(raw) <= 2 << 20 and base64.b64encode(raw).decode('ascii') == encoded
            and sha(raw) == entry['response_sha256'])
    return raw, decode(raw)


def verify_timeline(timeline, attrs, ownership, topology, start, end):
    """Inputs attrs/ownership/topology must already pass native parent replay."""
    ns, deployment, uid, rv = (attrs[key] for key in ('namespace', 'deployment', 'uid', 'resource_version'))
    generation = int(attrs['generation'])
    require(set(timeline) == {'schema_version', 'status', 'relationship', 'explanation', 'namespace', 'deployment',
                             'deployment_uid', 'generation', 'resource_version', 'collected_at', 'window_start',
                             'window_end', 'revisions', 'sources'}
            and timeline['schema_version'] == 'sre.change-timeline/v1' and timeline['status'] == 'OBSERVED'
            and timeline['explanation'] == EXPLANATION and timeline['namespace'] == ns and timeline['deployment'] == deployment
            and timeline['deployment_uid'] == uid and timeline['resource_version'] == rv
            and type(timeline['generation']) is int and timeline['generation'] == generation > 0)
    first, last, collected = map(utc_nanoseconds, (start, end, timeline['collected_at']))
    observed = utc_nanoseconds(attrs['observed_at'])
    require(first == utc_nanoseconds(timeline['window_start']) and last == utc_nanoseconds(timeline['window_end'])
            and first < last <= collected and last-first <= 86400*SECOND and first <= observed <= last
            and observed <= utc_nanoseconds(topology['observed_at']) <= collected <= observed+120*SECOND)
    require(type(timeline['sources']) is list and len(timeline['sources']) == 3)
    prefix = '/apis/apps/v1/namespaces/' + ns + '/'
    path = prefix + 'deployments/' + deployment
    (before_raw, before), (_, listing), (after_raw, _) = [source(entry, endpoint) for entry, endpoint in
        zip(timeline['sources'], (path, prefix+'replicasets', path), strict=True)]
    require(before_raw == after_raw and before['kind'] == 'Deployment' and before['apiVersion'] == 'apps/v1')
    meta = before['metadata']
    require(all(meta[k] == v for k, v in {'name': deployment, 'namespace': ns, 'uid': uid, 'resourceVersion': rv}.items())
            and type(meta['generation']) is int and meta['generation'] == generation
            and type(before['status']['observedGeneration']) is int and before['status']['observedGeneration'] == generation)
    require(type(ownership['chains']) is list and 0 < len(ownership['chains']) <= 8
            and all(chain['deployment']['sha256'] == sha(before_raw) for chain in ownership['chains']))
    require(listing['apiVersion'] == 'apps/v1' and listing['kind'] == 'ReplicaSetList'
            and nonempty(listing['metadata']['resourceVersion']) and listing['metadata'].get('continue', '') == ''
            and type(listing['items']) is list and len(listing['items']) <= 128)
    revisions, seen, names = [], set(), set()
    for item in listing['items']:
        m = item['metadata']
        refs = m.get('ownerReferences', [])
        require(type(refs) is list)
        matching = [ref for ref in refs if ref.get('uid') == uid and ref.get('kind') == 'Deployment' and ref.get('controller') is True]
        if not matching:
            continue
        require(len(matching) == 1 and len([ref for ref in refs if ref.get('controller') is True]) == 1
                and matching[0]['apiVersion'] == 'apps/v1' and matching[0]['name'] == deployment and m['namespace'] == ns
                and all(nonempty(m[k]) for k in ('uid', 'name', 'resourceVersion')) and m['uid'] != uid
                and m['uid'] not in seen and m['name'] not in names)
        seen.add(m['uid'])
        names.add(m['name'])
        revision = m['annotations']['deployment.kubernetes.io/revision']
        replicas = item['spec']['replicas']
        created = utc_nanoseconds(m['creationTimestamp'])
        require(type(revision) is str and re.fullmatch(r'[0-9]{1,20}', revision)
                and 0 < int(revision) < 2**64 and type(replicas) is int and 0 <= replicas < 2**31
                and created <= collected+5*SECOND)
        revisions.append({'uid': m['uid'], 'name': m['name'], 'revision': revision, 'created_at': m['creationTimestamp'],
                          'resource_version': m['resourceVersion'], 'replicas': replicas})
    require(bool(revisions))
    revisions.sort(key=lambda item: (utc_nanoseconds(item['created_at']), item['uid']))
    # Go serializes UTC time with normalized trailing zeros. Compare instants,
    # not their textual spelling, but require exact types for every other field.
    def normalized(rows):
        return canonical([{**row, 'created_at': utc_nanoseconds(row['created_at'])} for row in rows])
    require(type(timeline['revisions']) is list and normalized(timeline['revisions']) == normalized(revisions))
    by_uid = {row['uid']: row for row in revisions}
    for chain in ownership['chains']:
        rs = chain['replica_set']
        require(rs['uid'] in by_uid and all(rs[k] == by_uid[rs['uid']][k] for k in ('name', 'resource_version')))
    overlapping = [row['uid'] for row in revisions if first <= utc_nanoseconds(row['created_at']) <= last]
    relationship = 'TIME_OVERLAP_ONLY' if overlapping else 'NO_REVISION_CREATED_IN_WINDOW'
    require(timeline['relationship'] == relationship)
    return {'relationship': relationship, 'window_start': start, 'window_end': end, 'collected_at': timeline['collected_at'],
            'revision_count': len(revisions), 'overlapping_revision_count': len(overlapping), 'overlapping_revision_uids': overlapping,
            'revisions': revisions, 'root_cause_verified': False, 'source_authenticated': False,
            'recovery_verified': False, 'execution_authorized': False,
            'limitation': 'Retained rollout revisions only; temporal overlap or absence is not causal proof.'}
