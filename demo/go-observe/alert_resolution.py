#!/usr/bin/env python3
"""Offline association of a resolved notification; never close an incident."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from alert_webhook import MAX_ALERT, MAX_PLAN, read_private


def require(condition):
    if not condition:
        raise ValueError('resolution notification mismatch')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def invalid_constant(_):
    raise ValueError('invalid JSON constant')


def decode(raw):
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=invalid_constant)
    # Reject escaped unpaired surrogates, including in unused fields.
    json.dumps(obj, ensure_ascii=False, allow_nan=False).encode('utf-8')
    require(type(obj) is dict)
    return obj


def canonical(obj, fields):
    require(type(obj) is dict)
    names = {field.casefold(): field for field in fields}
    require(all(key.casefold() not in names or names[key.casefold()] == key for key in obj))


def labels(obj, target):
    canonical(obj, (*target, 'severity', 'alertname'))
    require(all(type(value) is str for value in obj.values()))
    require(all(obj.get(key) == value for key, value in target.items()))
    return obj


def timestamp(value):
    require(type(value) is str)
    match = re.fullmatch(r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})'
                         r'(?:\.([0-9]{1,9}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])', value)
    require(match is not None)
    seconds, fraction, offset = match.groups()
    instant = datetime.fromisoformat(seconds + offset).astimezone(timezone.utc)
    return instant, int((fraction or '').ljust(9, '0'))


def members(raw, target, status):
    obj = decode(raw)
    canonical(obj, ('receiver', 'status', 'groupKey', 'truncatedAlerts', 'commonLabels', 'commonAnnotations', 'alerts'))
    require(obj['status'] == status and type(obj['groupKey']) is str
            and 0 < len(obj['groupKey'].encode('utf-8')) <= 512 and obj['groupKey'].strip())
    require(type(obj['truncatedAlerts']) is int and obj['truncatedAlerts'] == 0)
    labels(obj['commonLabels'], target)
    alerts = obj['alerts']
    require(type(alerts) is list and 0 < len(alerts) <= 64)
    result = {}
    for item in alerts:
        canonical(item, ('status', 'fingerprint', 'labels', 'annotations', 'startsAt', 'endsAt'))
        fingerprint = item['fingerprint']
        require(type(fingerprint) is str and re.fullmatch(r'[0-9a-f]{16,64}', fingerprint)
                and fingerprint not in result and item['status'] == status)
        start = timestamp(item['startsAt'])
        if status == 'resolved':
            require(timestamp(item['endsAt']) > start)
        result[fingerprint] = (labels(item['labels'], target), start)
    return obj['groupKey'], result


def verify(args):
    firing, plan, resolved = (read_private(path, limit) for path, limit in
                              ((args.firing, MAX_ALERT), (args.plan, MAX_PLAN), (args.resolved, MAX_ALERT)))
    target = {name: getattr(args, name) for name in ('cluster', 'namespace', 'deployment')}
    require(members(firing, target, 'firing') == members(resolved, target, 'resolved'))
    native = args.native_cli
    require(native.is_absolute() and native.is_file() and os.access(native, os.X_OK))
    # Rebuild the existing firing plan using the same frozen bytes. Never pass
    # a resolved payload to the investigation planner or to a collector.
    with TemporaryDirectory(prefix='sre-resolution-') as directory:
        path = Path(directory) / 'firing.json'
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(firing)
        result = subprocess.run([str(native), 'plan-alert', '--file', str(path),
                                 '--cluster', args.cluster, '--namespace', args.namespace,
                                 '--deployment', args.deployment, '--out', '-'], cwd=directory,
                                env={'PATH': os.defpath, 'LANG': 'C.UTF-8'}, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
        require(result.returncode == 0 and result.stdout == plan)
    return {'schema_version': 'sre.alert-resolution/v1', 'status': 'RESOLUTION_NOTIFICATION_MATCHED',
            'firing_sha256': sha(firing), 'plan_sha256': sha(plan), 'resolved_sha256': sha(resolved),
            'member_count': len(members(firing, target, 'firing')[1]),
            'source_authenticated': False, 'root_cause_verified': False, 'recovery_verified': False,
            'execution_authorized': False, 'retry_authorized': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('firing', 'plan', 'resolved', 'native-cli'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('cluster', 'namespace', 'deployment'):
        parser.add_argument('--' + name, required=True)
    try:
        print(json.dumps(verify(parser.parse_args()), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError, subprocess.TimeoutExpired):
        print('UNKNOWN: resolution notification rejected', file=sys.stderr)
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
