#!/usr/bin/env python3
"""Offline verifier of an isolated control-plane ownership experiment.

The parent real-producer proof and native ownership verifier establish
binding; separate lab-admin GET snapshots corroborate projected digests and
controller references. This is not a signature or a production trust anchor.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from verify_real_producer_proof import (QUERY, TARGET, parse, require, sha,
                                        verify_proof)

FLAGS = ('source_authenticated', 'root_cause_verified', 'recovery_verified', 'execution_authorized')
RBAC = {'base_pod_get': 403, 'base_replicaset_get': 403, 'pod_get': 200,
        'replicaset_get': 200, 'pod_patch': 403, 'replicaset_patch': 403,
        'replicaset_list': 403, 'cross_namespace': 403, 'secrets': 403}


def bounded(path, limit=2 << 20):
    require(path.is_file() and not path.is_symlink())
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit)
    return raw


def verify_ownership(parent, proof, native, expected_sha):
    prior = verify_proof(parent, native, expected_sha)
    manifest = parse(bounded(proof / 'manifest.json'))
    require(set(manifest) == {'schema_version', 'status', 'git_sha', 'parent_manifest_sha256',
                              'files', 'synthetic_workload_fixture', *FLAGS}
            and manifest['schema_version'] == 'sre.alert-ownership-lab/v1'
            and manifest['status'] == 'PASS' and manifest['git_sha'] == expected_sha
            and manifest['parent_manifest_sha256'] == sha(bounded(parent / 'manifest.json'))
            and manifest['synthetic_workload_fixture'] is True and all(manifest[k] is False for k in FLAGS))
    raw = bounded(proof / 'ownership.json')
    report = parse(raw)
    require(1 <= len(report['chains']) <= 8)
    names = {'ownership.json', 'rbac.json', 'deployment.json'}
    for i in range(len(report['chains'])):
        names.update({f'pod-{i}.json', f'replicaset-{i}.json'})
    require(set(p.name for p in proof.iterdir()) == names | {'manifest.json'})
    files = {name: bounded(proof / name) for name in names}
    require(manifest['files'] == {name: sha(value) for name, value in files.items()}
            and parse(files['rbac.json']) == RBAC)
    args = [str(native), 'verify-alert-ownership-followup', '--alert-file', str(parent / 'alert.json'),
            '--plan', str(parent / 'plan.json'), '--bundle', str(parent / 'evidence.json'),
            '--followup', str(parent / 'readiness-followup.json'), '--ownership', str(proof / 'ownership.json'),
            '--expected-query', QUERY]
    for name, value in TARGET.items():
        args.extend(['--' + name, value])
    require(subprocess.run(args, check=True, capture_output=True, timeout=15).stdout == raw)
    fault = parse(bounded(parent / 'fault-pods.json'))
    fault_by_uid = {p['metadata']['uid']: p for p in fault['items']}
    for i, chain in enumerate(report['chains']):
        for kind, name, claim, ref in (
            ('Deployment', 'deployment.json', 'deployment', None),
            ('ReplicaSet', f'replicaset-{i}.json', 'replica_set', 'replica_set_controller'),
            ('Pod', f'pod-{i}.json', 'pod', 'pod_controller'),
        ):
            source = parse(files[name])
            m = source['metadata']
            require(source['kind'] == kind and source['apiVersion'] == ('v1' if kind == 'Pod' else 'apps/v1')
                    and chain[claim] == {'kind': kind, 'namespace': m['namespace'], 'name': m['name'],
                                         'uid': m['uid'], 'resource_version': m['resourceVersion'],
                                         'sha256': sha(files[name])})
            if ref:
                owners = [o for o in m['ownerReferences'] if o.get('controller') is True]
                require(len(owners) == 1)
                owner = owners[0]
                require(chain[ref] == {'api_version': owner['apiVersion'], 'kind': owner['kind'],
                                       'name': owner['name'], 'uid': owner['uid']})
            if kind == 'Pod':
                observed = fault_by_uid[m['uid']]['metadata']
                require(all(m[key] == observed[key] for key in ('name', 'namespace', 'uid', 'resourceVersion',
                                                               'ownerReferences')))
    return {'schema_version': 'sre.alert-ownership-lab-review/v1', 'status': 'STRUCTURALLY_LINKED',
            'git_sha': expected_sha, 'delivery_sha256': prior['delivery_sha256'],
            'chains': len(report['chains']), 'production_eligible': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('parent', 'proof', 'native-cli'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--expected-sha', required=True)
    args = parser.parse_args()
    try:
        result = verify_ownership(args.parent.absolute(), args.proof.absolute(), args.native_cli.absolute(), args.expected_sha)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        print('UNKNOWN: ownership lab proof rejected', file=sys.stderr)
        return 3
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
