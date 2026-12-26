"""Join pinned Pod EventList evidence without claiming freshness or causality."""
import os
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from alert_resolution import decode, require, sha
from alert_webhook import read_private

MAX_RAW = 2 << 20
MAX_REPORT = 256 << 10
MAX_PINS = 16384


def review_events(root, pin_file, pin, namespace, incident, delivery, parent, pods, native):
    require(root.is_dir() and not root.is_symlink())
    require(type(pods) is list and 0 < len(pods) <= 8)
    require(len({pod['uid'] for pod in pods}) == len(pods))
    require(native.is_absolute() and native.is_file() and os.access(native, os.X_OK))
    require(type(pin) is str and re.fullmatch(r'[0-9a-f]{64}', pin))
    pinned = read_private(pin_file, MAX_PINS)
    require(sha(pinned) == pin)
    manifest = decode(pinned)
    fixed = {'schema_version': 'sre.alert-event-pins/v1', 'namespace': namespace,
             'incident_id': incident, 'delivery_sha256': delivery, 'parent_bundle_sha256': parent}
    require(set(manifest) == {*fixed, 'pods'} and all(manifest[k] == v for k, v in fixed.items()))
    require(type(manifest['pods']) is list and len(manifest['pods']) == len(pods))
    names = {f'pod-{i}.{kind}.json' for i in range(len(pods)) for kind in ('raw', 'report')}
    require(set(p.name for p in root.iterdir()) == names)
    files, summaries, seen = {'event-pins.json': pin}, [], set()
    for i, (pod, entry) in enumerate(zip(pods, manifest['pods'], strict=True)):
        require(type(entry) is dict and set(entry) == {'uid', 'name', 'raw_sha256'}
                and all(entry[k] == pod[k] for k in ('uid', 'name')))
        raw_name, report_name = f'pod-{i}.raw.json', f'pod-{i}.report.json'
        data = read_private(root / raw_name, MAX_RAW)
        claimed = read_private(root / report_name, MAX_REPORT)
        digest = sha(data)
        require(digest == entry['raw_sha256'])
        report = decode(claimed)
        require(set(report) == {'schema_version', 'target', 'resource_version', 'raw_sha256', 'events', 'source_authenticated'}
                and report['schema_version'] == 'sre.pod-events/v1'
                and report['target'] == {'Namespace': namespace, 'Name': pod['name'], 'UID': pod['uid']}
                and report['raw_sha256'] == digest and report['source_authenticated'] is False
                and type(report['resource_version']) is str and bool(report['resource_version'].strip())
                and type(report['events']) is list and len(report['events']) <= 128)
        # Native verifier checks the exact raw bytes, identity, completeness
        # and projection. It reads only stdin and a private frozen report.
        with TemporaryDirectory(prefix='sre-event-review-') as directory:
            frozen = Path(directory) / 'report.json'
            frozen.write_bytes(claimed)
            result = subprocess.run([str(native), 'verify-events-report', '--namespace', namespace,
                                     '--pod', pod['name'], '--uid', pod['uid'], '--sha256', digest,
                                     '--report', str(frozen)], cwd=directory,
                                    env={'PATH': os.defpath, 'LANG': 'C.UTF-8'}, input=data,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
            require(result.returncode == 0 and result.stdout == b'STRUCTURALLY_LINKED\n'
                    and frozen.read_bytes() == claimed)
        for event in report['events']:
            require(type(event) is dict and set(event) == {'uid', 'type', 'reason'}
                    and type(event['uid']) is str and 0 < len(event['uid'].encode('utf-8')) <= 128
                    and bool(event['uid'].strip()) and event['uid'] not in seen
                    and event['type'] in ('Normal', 'Warning') and type(event['reason']) is str
                    and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', event['reason']))
            seen.add(event['uid'])
        warnings = [event for event in report['events'] if event['type'] == 'Warning']
        summaries.append({'pod_uid': pod['uid'], 'pod_name': pod['name'], 'resource_version': report['resource_version'],
                          'event_count': len(report['events']), 'warning_events': warnings})
        files['events/' + raw_name] = digest
        files['events/' + report_name] = sha(claimed)
    return {'status': 'STRUCTURALLY_LINKED', 'pods': summaries,
            'warning_event_count': sum(len(row['warning_events']) for row in summaries),
            'event_freshness_verified': False, 'source_authenticated': False, 'root_cause_verified': False,
            'recovery_verified': False, 'execution_authorized': False,
            'limitation': 'Retained EventList reasons only; no incident-window timing, occurrence count, absence of failure, or causal verdict.'}, files
