#!/usr/bin/env python3
"""Review a frozen worker v4 result and separately pinned Pod EventList evidence."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from alert_event_evidence import MAX_PINS, MAX_RAW, MAX_REPORT, review_events
from alert_resolution import decode, require, sha
from alert_webhook import private_dir, read_private

FLAGS = ('source_authenticated', 'root_cause_verified', 'recovery_verified', 'execution_authorized')


def render(args):
    import render_alert_topology_report as topology

    root = args.worker_result.absolute()
    limits = {**topology.WORKER_LIMITS, 'receipt.json': 4096}
    require(private_dir(root) and set(p.name for p in root.iterdir()) == set(limits))
    files = {name: read_private(root / name, limit) for name, limit in limits.items()}
    receipt = decode(files['receipt.json'])
    require(receipt['schema_version'] == 'sre.alert-worker/v4' and receipt['status'] == 'REVIEWED')
    # Reuse the full existing v4 verifier on the exact frozen result, never
    # collect sources or reinterpret a saved report as native verification.
    with TemporaryDirectory(prefix='sre-event-parent-') as directory:
        frozen = Path(directory) / root.name
        frozen.mkdir(mode=0o700)
        for name, data in files.items():
            (frozen / name).write_bytes(data)
        options = {**vars(args), 'worker_result': frozen, 'ownership': None, 'service_topology': None,
                   'change_timeline': None, 'change_window_start': None, 'change_window_end': None}
        parent = topology.render(SimpleNamespace(**options))
        require(topology.encode(parent) == files['topology-report.json'])
    require(parent['schema_version'] == 'sre.alert-topology-report/v3' and parent['status'] == 'STRUCTURALLY_LINKED'
            and parent['delivery_sha256'] == receipt['delivery_sha256']
            and root.name == 'delivery-' + parent['delivery_sha256']
            and parent['service']['namespace'] == args.namespace
            and parent['candidate']['supplied_status'] == 'unverified'
            and parent['independently_verified'] is False and all(parent[k] is False for k in FLAGS))
    pods = [{'uid': row['pod_uid'], 'name': row['pod_name']} for row in parent['pods']]
    evidence, digests = review_events(args.event_dir, args.event_pins, args.event_pins_sha256, args.namespace,
                                     parent['incident_id'], parent['delivery_sha256'], parent['parent_bundle_sha256'],
                                     pods, args.native_cli)
    # Check all original inventories and bytes again before emitting the
    # independent supplement. This is a snapshot, not a live lock.
    require(private_dir(root) and set(p.name for p in root.iterdir()) == set(limits)
            and all(read_private(root / name, limit) == files[name] for name, limit in limits.items()))
    event_limits = {f'pod-{i}.{kind}.json': limit for i in range(len(pods))
                    for kind, limit in (('raw', MAX_RAW), ('report', MAX_REPORT))}
    require(args.event_dir.is_dir() and not args.event_dir.is_symlink()
            and set(p.name for p in args.event_dir.iterdir()) == set(event_limits)
            and sha(read_private(args.event_pins, MAX_PINS)) == digests['event-pins.json']
            and all(sha(read_private(args.event_dir / name, limit)) == digests['events/' + name]
                    for name, limit in event_limits.items()))
    return {'schema_version': 'sre.alert-event-supplement/v1', 'status': 'STRUCTURALLY_LINKED',
            'incident_id': parent['incident_id'], 'delivery_sha256': parent['delivery_sha256'],
            'parent_bundle_sha256': parent['parent_bundle_sha256'],
            'worker_receipt_sha256': sha(files['receipt.json']),
            'topology_report_sha256': sha(files['topology-report.json']),
            'topology_report': parent, 'event_evidence': evidence, 'files': digests,
            'event_freshness_verified': False, 'independently_verified': False, **{key: False for key in FLAGS}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('worker-result', 'native-cli', 'event-dir', 'event-pins'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('cluster', 'namespace', 'deployment', 'expected-query', 'service', 'service-uid',
                 'expected-selector', 'event-pins-sha256'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--expected-target-port', type=int, required=True)
    try:
        print(json.dumps(render(parser.parse_args()), sort_keys=True))
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, OverflowError, RecursionError, subprocess.TimeoutExpired):
        print('UNKNOWN: event supplement rejected', file=sys.stderr)
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
