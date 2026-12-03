#!/usr/bin/env python3
"""Bind two local delivery receipts to exact evidence bytes before native review."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

BINDING = {'schema_version', 'delivery_key', 'incident_id', 'raw_alert_sha256',
           'plan_file_sha256', 'bundle_sha256', 'bundle_file_sha256'}
FLAGS = ('source_authenticated', 'authorizes_execution', 'root_cause_verified', 'recovery_verified')
RECEIPT = BINDING | {'status', 'bundle_path', 'fresh_observation', *FLAGS}


def require(condition):
    if not condition:
        raise ValueError('delivery binding mismatch')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit)
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        require(len(raw) == info.st_size and (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                == (after.st_size, after.st_mtime_ns, after.st_ctime_ns))
    return raw


def unique(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj)
        obj[key] = value
    return obj


def reject_constant(_):
    raise ValueError('invalid JSON constant')


def decode(raw):
    obj = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    require(type(obj) is dict)
    return obj


def verify(store, alert, plan, first_path, second_path, out):
    store = Path(store).absolute()
    mode = store.lstat().st_mode
    require(stat.S_ISDIR(mode) and not mode & 0o077)
    first, second = (decode(read(path, 4096)) for path in (first_path, second_path))
    for receipt, status, fresh in ((first, 'COLLECTED', True), (second, 'REUSED', False)):
        require(set(receipt) == RECEIPT and receipt['schema_version'] == 'sre.alert-delivery/v1'
                and receipt['status'] == status and receipt['fresh_observation'] is fresh
                and all(receipt[k] is False for k in FLAGS))
    binding = {key: first[key] for key in BINDING}
    require(binding == {key: second[key] for key in BINDING})
    for key in ('delivery_key', 'raw_alert_sha256', 'plan_file_sha256', 'bundle_sha256', 'bundle_file_sha256'):
        require(type(binding[key]) is str and re.fullmatch(r'[0-9a-f]{64}', binding[key]))
    key = binding['delivery_key']
    path = store / f'delivery-{key}.json'
    require(first['bundle_path'] == second['bundle_path'] == str(path))
    require(decode(read(store / f'delivery-{key}.binding.json', 4096)) == binding)
    require(sha(read(alert, 1 << 20)) == binding['raw_alert_sha256']
            and sha(read(plan, 1 << 20)) == binding['plan_file_sha256'])
    raw = read(path, 16 << 20)
    require(sha(raw) == binding['bundle_file_sha256'])
    bundle = decode(raw)
    require(bundle['incident']['incident_id'] == binding['incident_id']
            and bundle['metadata']['bundle_sha256'] == binding['bundle_sha256'])
    # Publish only the exact checked bytes; native verify-alert-evidence still
    # owns semantic review. Neither receipt establishes source authenticity.
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)


def main(args):
    if len(args) != 6:
        return 2
    try:
        verify(*args)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        print('UNKNOWN: delivery gate rejected', file=sys.stderr)
        return 3
    print('PASS: collected and reused receipts match one frozen bundle')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
