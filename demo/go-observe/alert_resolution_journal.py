#!/usr/bin/env python3
"""Append an offline notification association to a private local journal."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from alert_resolution import require, sha, verify
from alert_webhook import MAX_ALERT, MAX_PLAN, private_dir, read_private, sync_dir

LIMITS = {'firing.json': MAX_ALERT, 'plan.json': MAX_PLAN, 'resolved.json': MAX_ALERT}


def write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def exists(path):
    return path.exists() or path.is_symlink()


def record(args):
    root = args.journal.absolute()
    require(private_dir(root))
    raw = {}
    for name, limit in LIMITS.items():
        path = getattr(args, name.removesuffix('.json'))
        require(not path.resolve().is_relative_to(root.resolve()))
        raw[name] = read_private(path, limit)
    # Verify the very bytes to be published, not independently reopened inputs.
    with TemporaryDirectory(prefix='.incoming-', dir=root) as directory:
        stage = Path(directory)
        for name, data in raw.items():
            write(stage / name, data)
        frozen = SimpleNamespace(**vars(args))
        for name in LIMITS:
            setattr(frozen, name.removesuffix('.json'), stage / name)
        receipt = verify(frozen)
        for name, data in raw.items():
            require(read_private(stage / name, LIMITS[name]) == data)
        digests = [sha(raw[name]) for name in LIMITS]
        key = sha(('sre.alert-resolution-record/v1:' + ':'.join(digests)).encode('ascii'))
        require([receipt['firing_sha256'], receipt['plan_sha256'], receipt['resolved_sha256']] == digests)
        stored = {**receipt, 'record_sha256': key}
        encoded = (json.dumps(stored, sort_keys=True) + '\n').encode('utf-8')
        dest = root / ('resolution-' + key)
        claim = root / ('.claim-' + key)
        # Serialize cooperating local publishers. A killed process leaves its
        # claim; no automated reconciliation, worker retry or incident closure.
        claim.mkdir(mode=0o700)
        sync_dir(root)
        if exists(dest):
            require(private_dir(dest) and set(p.name for p in dest.iterdir()) == {*LIMITS, 'receipt.json'})
            require(all(read_private(dest / name, limit) == raw[name] for name, limit in LIMITS.items()))
            require(read_private(dest / 'receipt.json', 4096) == encoded)
            status = 'REUSED'
        else:
            write(stage / 'receipt.json', encoded)
            sync_dir(stage)
            require(not exists(dest))
            os.rename(stage, dest)
            status = 'RECORDED'
        sync_dir(root)
        claim.rmdir()
        sync_dir(root)
    return {**stored, 'journal_status': status}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('firing', 'plan', 'resolved', 'native-cli', 'journal'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('cluster', 'namespace', 'deployment'):
        parser.add_argument('--' + name, required=True)
    try:
        print(json.dumps(record(parser.parse_args()), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError, subprocess.TimeoutExpired):
        print('UNKNOWN: resolution journal rejected; inspect local claim', file=sys.stderr)
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
