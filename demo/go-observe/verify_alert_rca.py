#!/usr/bin/env python3
"""Check the report projection after native verify-alert-evidence succeeds.

This is a local lab binding, not an independent source or root-cause audit.
"""
import argparse
import json
import re
from pathlib import Path
import sys


def require(condition):
    if not condition:
        raise ValueError('alert RCA binding mismatch')


LEGACY_WORKER = 'sre.alert-worker/v1'
DIAGNOSTIC_WORKER = 'sre.alert-worker/v2'
WORKER_SCHEMAS = (LEGACY_WORKER, DIAGNOSTIC_WORKER)

# Policy v2 is intentionally small: these are investigation candidates, not
# fault classifications or proof of causation. Never interpret arbitrary
# operator PromQL, alert annotations, pod phase, or labels as a probe verdict.
STATEMENTS = {
    'alert-scale-zero': (
        'Deployment is configured with zero replicas and the selected Pod list is empty. '
        'This may explain workload unavailability; inspect the scaling change history '
        'and confirm that the alert target actually depends on this Deployment.'
    ),
    'alert-zero-ready-running': (
        'Deployment reports zero ready replicas despite running selector-matched Pods. '
        'This may explain workload unavailability; inspect Pod readiness conditions, '
        'probe configuration, rollout history and dependencies. Running phase alone '
        'does not establish a readiness probe failure.'
    ),
}


def counter(attrs, field, maximum):
    value = attrs[field]
    require(type(value) is str and len(value) <= 19 and re.fullmatch(r'0|[1-9][0-9]*', value))
    result = int(value)
    require(result <= maximum)
    return result


def diagnostic_hypotheses(bundle):
    """Deterministic v2 projection of *already native-reviewed* observation facts."""
    require(bundle['hypotheses'] == [])
    items = bundle['evidence']
    require(type(items) is list and len(items) == 2
            and {item['source'] for item in items} == {'kubernetes', 'prometheus'})
    ids = [item['evidence_id'] for item in items]
    require(all(type(value) is str and bool(value.strip()) for value in ids) and len(set(ids)) == 2)
    kube = next(item for item in items if item['source'] == 'kubernetes')
    attrs = kube['attributes']
    generation = counter(attrs, 'generation', (1 << 63) - 1)
    observed = counter(attrs, 'observed_generation', (1 << 63) - 1)
    desired = counter(attrs, 'desired_replicas', (1 << 31) - 1)
    ready = counter(attrs, 'ready_replicas', (1 << 31) - 1)
    require(observed <= generation)
    encoded = attrs['pods_json']
    require(type(encoded) is str and 0 < len(encoded.encode('utf-8')) <= 2 << 20)
    pods = json.loads(encoded, object_pairs_hook=unique, parse_constant=reject_constant)
    require(type(pods) is list and len(pods) <= 100)
    for pod in pods:
        require(type(pod) is dict and set(pod) == {'uid', 'name', 'phase'}
                and all(type(pod[k]) is str and bool(pod[k].strip()) for k in ('uid', 'name'))
                and pod['phase'] in ('Pending', 'Running', 'Succeeded', 'Failed', 'Unknown'))
    require(len({pod['uid'] for pod in pods}) == len({pod['name'] for pod in pods}) == len(pods))
    if generation == 0 or observed != generation or ready != 0:
        return []
    if desired == 0 and not pods:
        key = 'alert-scale-zero'
    elif desired > 0 and len(pods) == desired and all(pod['phase'] == 'Running' for pod in pods):
        key = 'alert-zero-ready-running'
    else:
        return []
    return [{'hypothesis_id': key, 'statement': STATEMENTS[key], 'status': 'unverified',
             'evidence_ids': [kube['evidence_id']]}]


def expected_projection(bundle, worker_schema):
    require(worker_schema in WORKER_SCHEMAS and bundle['hypotheses'] == [])
    if worker_schema == LEGACY_WORKER:
        return []
    return [{'hypothesis_id': item['hypothesis_id'], 'statement': item['statement'],
             'supplied_status': 'unverified', 'evidence_ids': item['evidence_ids'],
             'missing_evidence_ids': [], 'ambiguous_evidence_ids': [],
             'references_resolved': True} for item in diagnostic_hypotheses(bundle)]


def verify(bundle, review, report, *, worker_schema=LEGACY_WORKER):
    require(review['schema_version'] == 'sre.alert-evidence-review/v1'
            and review['status'] == 'STRUCTURALLY_LINKED'
            and review['incident_id'] == bundle['incident']['incident_id']
            and review['canonical_bundle_sha256'] == bundle['metadata']['bundle_sha256']
            and type(review['evidence_count']) is int
            and review['evidence_count'] == len(bundle['evidence']) == 2
            and all(review[k] is False for k in ('source_authenticated', 'authorizes_execution',
                                                'root_cause_verified', 'recovery_verified')))
    require(report['schema_version'] == 'rca-report/v1'
            and report['incident'] == bundle['incident']
            and report['evidence'] == bundle['evidence']
            and report['hypotheses'] == expected_projection(bundle, worker_schema)
            and report['duplicate_evidence_ids'] == []
            and report['independently_verified'] is False
            and report['execution_authorized'] is False)
    require(all(item['references_resolved'] is True for item in report['hypotheses']))
    if worker_schema == DIAGNOSTIC_WORKER:
        require(set(report) <= {'schema_version', 'incident', 'evidence', 'hypotheses',
                                'timeline', 'undated_events', 'duplicate_evidence_ids',
                                'independently_verified', 'execution_authorized'})


def unique(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj)
        obj[key] = value
    return obj


def reject_constant(_):
    raise ValueError('invalid JSON constant')


def read(path):
    with Path(path).open('rb') as stream:
        raw = stream.read((16 << 20) + 1)
    require(0 < len(raw) <= 16 << 20)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)


def main(args):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker-schema', choices=WORKER_SCHEMAS, default=LEGACY_WORKER,
                        help='version of the worker receipt; v1 is the historical empty projection')
    parser.add_argument('files', nargs=3)
    options = parser.parse_args(args)
    try:
        verify(*(read(path) for path in options.files), worker_schema=options.worker_schema)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        print('UNKNOWN: alert RCA binding rejected', file=sys.stderr)
        return 3
    print('PASS: RCA projection matches structurally reviewed alert evidence')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
