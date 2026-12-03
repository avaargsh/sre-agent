#!/usr/bin/env python3
"""Check the report projection after native verify-alert-evidence succeeds.

This is a local lab binding, not an independent source or root-cause audit.
"""
import json
from pathlib import Path
import sys


def require(condition):
    if not condition:
        raise ValueError('alert RCA binding mismatch')


def verify(bundle, review, report):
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
            and report['hypotheses'] == bundle['hypotheses'] == []
            and report['duplicate_evidence_ids'] == []
            and report['independently_verified'] is False
            and report['execution_authorized'] is False)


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
    if len(args) != 3:
        return 2
    try:
        verify(*(read(path) for path in args))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        print('UNKNOWN: alert RCA binding rejected', file=sys.stderr)
        return 3
    print('PASS: RCA projection matches structurally reviewed alert evidence')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
