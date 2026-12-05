#!/usr/bin/env python3
"""Read-only local delivery status; never an instruction to retry or release a claim."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

from alert_webhook import private_dir, read_private, MAX_ALERT, MAX_PLAN
from verify_alert_rca import unique, reject_constant, verify, WORKER_SCHEMAS, FOLLOWUP_WORKER, FOLLOWUP_FILE, check_followup, TOPOLOGY_WORKER
import render_alert_topology_report as topology

FLAGS = ('source_authenticated', 'root_cause_verified', 'recovery_verified', 'execution_authorized')
LIMITS = {'alert.json': MAX_ALERT, 'plan.json': MAX_PLAN, 'evidence.json': 16 << 20,
          'review.json': 16 << 20, 'rca.json': 16 << 20}


def require(condition):
    if not condition:
        raise ValueError('invalid local artifacts')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    value = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    require(type(value) is dict)
    return value


def present(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def inspect(delivery, results):
    delivery, results = delivery.absolute(), results.absolute()
    require(private_dir(delivery.parent) and private_dir(delivery) and private_dir(results))
    require(not results.resolve().is_relative_to(delivery.parent.resolve())
            and not delivery.parent.resolve().is_relative_to(results.resolve()))
    require(set(p.name for p in delivery.iterdir()) == {'alert.json', 'plan.json'})
    raw = read_private(delivery / 'alert.json', MAX_ALERT)
    plan = read_private(delivery / 'plan.json', MAX_PLAN)
    key = sha((sha(raw) + ':' + sha(plan)).encode('ascii'))
    require(delivery.name == 'delivery-' + key)
    claim, dest = results / ('.claim-' + key), results / delivery.name
    claimed, published = present(claim), present(dest)
    if claimed:
        require(private_dir(claim))
        # A claim can mean active, failed, or interrupted. Even a result next
        # to it cannot establish that publication and cleanup finished.
        state = 'HOLD'
    elif published:
        require(private_dir(dest))
        receipt_raw = read_private(dest / 'receipt.json', 4096)
        receipt = decode(receipt_raw)
        if receipt['schema_version'] == TOPOLOGY_WORKER:
            limits = topology.WORKER_LIMITS
        else:
            limits = {**LIMITS, FOLLOWUP_FILE: 1 << 20} if receipt['schema_version'] == FOLLOWUP_WORKER else LIMITS
        require(set(p.name for p in dest.iterdir()) == {*limits, 'receipt.json'})
        files = {name: read_private(dest / name, limit) for name, limit in limits.items()}
        require(set(receipt) == {'schema_version', 'status', 'delivery_sha256', 'files', *FLAGS}
                and receipt['schema_version'] in WORKER_SCHEMAS and receipt['status'] == 'REVIEWED'
                and receipt['delivery_sha256'] == key and all(receipt[k] is False for k in FLAGS)
                and receipt['files'] == {name: sha(content) for name, content in files.items()}
                and files['alert.json'] == raw and files['plan.json'] == plan)
        review = decode(files['review.json'])
        require(review['raw_alert_sha256'] == sha(raw) and review['plan_file_sha256'] == sha(plan))
        bundle = decode(files['evidence.json'])
        verify(bundle, review, decode(files['rca.json']), worker_schema=receipt['schema_version'])
        if receipt['schema_version'] in (FOLLOWUP_WORKER, TOPOLOGY_WORKER):
            check_followup(bundle, decode(files[FOLLOWUP_FILE]))
        if receipt['schema_version'] == TOPOLOGY_WORKER:
            projection = topology.project({name: data for name, data in files.items() if name != topology.REPORT_FILE},
                                          worker_bound=True)
            require(topology.encode(projection) == files[topology.REPORT_FILE])
        require(all(read_private(dest / name, limit) == files[name] for name, limit in limits.items())
                and read_private(dest / 'receipt.json', 4096) == receipt_raw)
        state = 'REVIEWED'
    else:
        state = 'PENDING'
    # Observational snapshot only: a competing consumer can change it after
    # this check. Do not use this output as a lock or retry decision.
    require(present(claim) == claimed and present(dest) == published
            and read_private(delivery / 'alert.json', MAX_ALERT) == raw
            and read_private(delivery / 'plan.json', MAX_PLAN) == plan)
    return state, key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('delivery', 'results'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        state, key = inspect(args.delivery, args.results)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError):
        state, key = 'UNKNOWN', None
    print(json.dumps({'schema_version': 'sre.alert-local-status/v1', 'status': state,
                      'delivery_sha256': key, 'retry_authorized': False,
                      **{flag: False for flag in FLAGS}}, sort_keys=True))
    return 3 if state == 'UNKNOWN' else 0


if __name__ == '__main__':
    sys.exit(main())
