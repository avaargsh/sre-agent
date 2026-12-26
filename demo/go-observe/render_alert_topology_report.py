#!/usr/bin/env python3
"""Render a v3 RCA supplement or replay a frozen integrated worker v4 topology report."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import json
from tempfile import TemporaryDirectory

from alert_resolution import decode, require, sha
from alert_webhook import MAX_ALERT, MAX_PLAN, private_dir, read_private
import verify_alert_rca as rca
from alert_change_timeline import MAX_TIMELINE, verify_timeline

FLAGS = ('source_authenticated', 'root_cause_verified', 'recovery_verified', 'execution_authorized')
LIMITS = {'alert.json': MAX_ALERT, 'plan.json': MAX_PLAN, 'evidence.json': 16 << 20,
          'review.json': 16 << 20, 'rca.json': 16 << 20, 'readiness-followup.json': 1 << 20}


def replay(native, stage, command, args, expected):
    result = subprocess.run([str(native), command, *map(str, args)], cwd=stage,
                            env={'PATH': os.defpath, 'LANG': 'C.UTF-8'}, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    require(result.returncode == 0 and result.stdout == expected)


TOPOLOGY_LIMITS = {**LIMITS, 'ownership.json': 1 << 20, 'service-topology.json': 1 << 20}
REPORT_FILE = 'topology-report.json'
WORKER_LIMITS = {**TOPOLOGY_LIMITS, REPORT_FILE: 1 << 20}


def encode(report):
    return (json.dumps(report, sort_keys=True) + '\n').encode()


def project(files, *, worker_bound=False):
    """Recompute the local join from exact frozen bytes; no source authority."""
    require(set(files) == (set(TOPOLOGY_LIMITS) if worker_bound else set(TOPOLOGY_LIMITS) | {'receipt.json'}))
    delivery = sha((sha(files['alert.json']) + ':' + sha(files['plan.json'])).encode('ascii'))
    bundle, review, report, readiness = (decode(files[name]) for name in ('evidence.json', 'review.json', 'rca.json', 'readiness-followup.json'))
    require(review['raw_alert_sha256'] == sha(files['alert.json']) and review['plan_file_sha256'] == sha(files['plan.json']))
    rca.verify(bundle, review, report, worker_schema=rca.FOLLOWUP_WORKER)
    rca.check_followup(bundle, readiness)
    ownership, topology = (decode(files[name]) for name in ('ownership.json', 'service-topology.json'))
    incident, parent = bundle['incident']['incident_id'], bundle['metadata']['bundle_sha256']
    for item, schema in ((ownership, 'sre.alert-ownership-followup/v1'), (topology, 'sre.alert-service-topology/v1')):
        require(item['schema_version'] == schema and item['status'] == 'LINKED'
                and item['incident_id'] == incident and item['parent_bundle_sha256'] == parent
                and all(item[k] is False for k in FLAGS))
    require(ownership['readiness_sha256'] == sha(files['readiness-followup.json'])
            and topology['ownership_sha256'] == sha(files['ownership.json']))
    # All rounds must remain inside the native parent's original window.
    kube = next(item for item in bundle['evidence'] if item['source'] == 'kubernetes')
    times = [rca.utc_nanoseconds(value) for value in (kube['attributes']['observed_at'],
             readiness['observed_at'], ownership['observed_at'], topology['observed_at'])]
    require(times == sorted(times) and times[-1] - times[0] <= 120 * 10**9)
    target = topology['target']
    require(set(target) == {'namespace', 'name', 'uid'} and target['namespace'] == readiness['namespace']
            and all(type(v) is str and bool(v.strip()) for v in target.values()))
    require(type(topology['expected_target_port']) is int and 1 <= topology['expected_target_port'] <= 65535)
    # A compact human-consumable join, without interpreting metric values,
    # modifying the original hypothesis, or promoting it to a proven cause.
    pods, chains, links = readiness['pods'], ownership['chains'], topology['links']
    require(type(chains) is list and type(links) is list and 0 < len(pods) == len(chains) == len(links) <= 8)
    rows = []
    for pod, chain, link in zip(pods, chains, links, strict=True):
        require(chain['deployment']['uid'] == readiness['deployment_uid']
                and chain['deployment']['name'] == readiness['deployment']
                and chain['deployment']['resource_version'] == readiness['deployment_resource_version']
                and all(chain['pod'][k] == pod[k] for k in ('uid', 'name', 'resource_version'))
                and link['pod_uid'] == pod['uid'] and link['pod_name'] == pod['name']
                and link['pod_resource_version'] == pod['resource_version']
                and pod['ready_condition'] in ('True', 'False') and type(link['ready']) is bool
                and link['ready'] == (pod['ready_condition'] == 'True'))
        rows.append({'pod_uid': pod['uid'], 'pod_name': pod['name'], 'pod_ready_condition': pod['ready_condition'],
                     'replica_set_uid': chain['replica_set']['uid'], 'replica_set_name': chain['replica_set']['name'],
                     'slice_uid': link['slice_uid'], 'slice_name': link['slice_name'], 'endpoint_ready': link['ready']})
    require(type(topology['ready_endpoints']) is int and topology['ready_endpoints'] == sum(row['endpoint_ready'] for row in rows))
    profile = {'expected_target_port': topology['expected_target_port'],
               'expected_selector': topology['expected_selector']} if worker_bound else {}
    return {'schema_version': 'sre.alert-topology-report/v3' if worker_bound else 'sre.alert-topology-report/v1',
            'status': 'STRUCTURALLY_LINKED', 'incident_id': incident,
            'delivery_sha256': delivery, 'parent_bundle_sha256': parent, 'candidate': report['hypotheses'][0],
            'deployment_uid': readiness['deployment_uid'], 'service': target, **profile,
            'ready_endpoints': topology['ready_endpoints'], 'pods': rows,
            'observed_at': {name: item['observed_at'] for name, item in (('readiness', readiness), ('ownership', ownership), ('service_topology', topology))},
            'files': {name: sha(data) for name, data in files.items()},
            'unverified': ['readiness failure cause', 'alert dependency and actual traffic path', 'service recovery'],
            'independently_verified': False, **{flag: False for flag in FLAGS}}


def native_verify(args, files):
    """Replay only offline commands against a private snapshot."""
    topology = decode(files['service-topology.json'])
    require(topology['target'] == {'namespace': args.namespace, 'name': args.service, 'uid': args.service_uid})
    require(type(topology['expected_target_port']) is int and topology['expected_target_port'] == args.expected_target_port)
    native = args.native_cli
    require(native.is_absolute() and native.is_file() and os.access(native, os.X_OK))
    with TemporaryDirectory(prefix='sre-topology-report-') as directory:
        stage = Path(directory)
        for name, data in files.items():
            (stage / name).write_bytes(data)
        common = ['--alert-file', stage / 'alert.json', '--plan', stage / 'plan.json', '--bundle', stage / 'evidence.json',
                  '--cluster', args.cluster, '--namespace', args.namespace, '--deployment', args.deployment,
                  '--expected-query', args.expected_query]
        replay(native, stage, 'verify-alert-evidence', common, files['review.json'])
        replay(native, stage, 'verify-alert-service-topology', [*common, '--followup', stage / 'readiness-followup.json',
               '--ownership', stage / 'ownership.json', '--service-topology', stage / 'service-topology.json',
               '--service', args.service, '--service-uid', args.service_uid, '--expected-target-port', args.expected_target_port,
               '--expected-selector', args.expected_selector], files['service-topology.json'])
        require(all((stage / name).read_bytes() == data for name, data in files.items()))


def render(args):
    root = args.worker_result
    require(root.is_dir() and not root.is_symlink())
    receipt_raw = read_private(root / 'receipt.json', 4096)
    receipt = decode(receipt_raw)
    integrated = receipt['schema_version'] == rca.TOPOLOGY_WORKER
    limits = WORKER_LIMITS if integrated else LIMITS
    require(set(p.name for p in root.iterdir()) == {*limits, 'receipt.json'})
    files = {name: read_private(root / name, limit) for name, limit in limits.items()}
    delivery = sha((sha(files['alert.json']) + ':' + sha(files['plan.json'])).encode('ascii'))
    require(root.name == 'delivery-' + delivery)
    require(set(receipt) == {'schema_version', 'status', 'delivery_sha256', 'files', *FLAGS}
            and receipt['schema_version'] in (rca.FOLLOWUP_WORKER, rca.TOPOLOGY_WORKER)
            and receipt['status'] == 'REVIEWED'
            and receipt['delivery_sha256'] == delivery and all(receipt[k] is False for k in FLAGS)
            and receipt['files'] == {name: sha(data) for name, data in files.items()})
    if integrated:
        require(private_dir(root) and args.ownership is None and args.service_topology is None)
        saved_report = files.pop(REPORT_FILE)
    else:
        require(args.ownership is not None and args.service_topology is not None)
        files['receipt.json'] = receipt_raw
        files['ownership.json'] = read_private(args.ownership, 2 << 20)
        files['service-topology.json'] = read_private(args.service_topology, 2 << 20)
    report = project(files, worker_bound=integrated)
    if integrated:
        require(encode(report) == saved_report)
    native_verify(args, files)
    # Never verify a moving or replaced result; no source reads on replay.
    require(read_private(root / 'receipt.json', 4096) == receipt_raw
            and all(read_private(root / name, limit) == (saved_report if name == REPORT_FILE else files[name])
                    for name, limit in limits.items()))
    if not integrated:
        require(read_private(args.ownership, 2 << 20) == files['ownership.json']
                and read_private(args.service_topology, 2 << 20) == files['service-topology.json'])
    options = (args.change_timeline, args.change_window_start, args.change_window_end)
    if any(value is not None for value in options):
        # Historical standalone v3 worker supplements support a separate
        # rollout timeline. A v4 replay must reproduce its frozen report.
        require(not integrated and all(options))
        change_raw = read_private(args.change_timeline, MAX_TIMELINE)
        bundle, ownership, topology = (decode(files[name]) for name in
                                       ('evidence.json', 'ownership.json', 'service-topology.json'))
        kube = next(item for item in bundle['evidence'] if item['source'] == 'kubernetes')
        report['change_timeline'] = verify_timeline(decode(change_raw), kube['attributes'], ownership, topology,
                                                    args.change_window_start, args.change_window_end)
        report['files']['change-timeline.json'] = sha(change_raw)
        report['schema_version'] = 'sre.alert-topology-report/v2'
        report['unverified'].append('causality of retained rollout revisions')
        require(read_private(args.change_timeline, MAX_TIMELINE) == change_raw)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('worker-result', 'native-cli'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('ownership', 'service-topology'):
        parser.add_argument('--' + name, type=Path)
    for name in ('cluster', 'namespace', 'deployment', 'expected-query', 'service', 'service-uid', 'expected-selector'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--expected-target-port', type=int, required=True)
    parser.add_argument('--change-timeline', type=Path)
    parser.add_argument('--change-window-start')
    parser.add_argument('--change-window-end')
    try:
        print(json.dumps(render(parser.parse_args()), sort_keys=True))
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, OverflowError, RecursionError, subprocess.TimeoutExpired):
        print('UNKNOWN: topology report rejected', file=sys.stderr)
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
