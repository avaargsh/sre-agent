#!/usr/bin/env python3
"""Review exported episode/journal association without mutating source files."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from alert_resolution import decode, members, require, sha, verify
from alert_webhook import MAX_ALERT, MAX_PLAN, read_private

PROOF = {'representative.json': 4096, 'firing-replay.json': 4096,
         'variant-receipt.json': 4096, 'variant-alert.json': MAX_ALERT,
         'variant-plan.json': MAX_PLAN, 'resolution-record-key.txt': 65}
JOURNAL = {'firing.json': MAX_ALERT, 'plan.json': MAX_PLAN,
           'resolved.json': MAX_ALERT, 'receipt.json': 4096}


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':')) + '\n').encode('ascii')


def snapshot(root, inventory):
    require(root.is_dir() and not root.is_symlink())
    require(set(path.name for path in root.iterdir()) == set(inventory))
    return {name: read_private(root / name, limit) for name, limit in inventory.items()}


def review(args):
    proof = snapshot(args.episode_proof, PROOF)
    journal = snapshot(args.resolution_record, JOURNAL)
    scope = {name: getattr(args, name) for name in ('cluster', 'namespace', 'deployment')}
    firing, plan, resolved = (journal[name] for name in ('firing.json', 'plan.json', 'resolved.json'))
    variant, variant_plan = proof['variant-alert.json'], proof['variant-plan.json']
    group, alerts = members(firing, scope, 'firing')
    require(members(variant, scope, 'firing') == (group, alerts))
    require(firing != variant)
    # Recompute the public identity contract rather than trust index markers.
    canonical = [[fingerprint, labels, instant.isoformat(), fraction]
                 for fingerprint, (labels, (instant, fraction)) in sorted(alerts.items())]
    episode = sha(encoded(['sre.alert-episode/v1', scope, group, canonical]))
    first, second = [sha((sha(body) + ':' + sha(planned)).encode('ascii'))
                     for body, planned in ((firing, plan), (variant, variant_plan))]
    require(first != second)
    require(encoded(decode(proof['representative.json'])) == encoded({'episode_sha256': episode, 'delivery_sha256': first}))
    for name, delivery, body, status in (('firing-replay.json', first, firing, 'REUSED'),
                                         ('variant-receipt.json', second, variant, 'ACCEPTED')):
        expected = {'status': status, 'delivery_sha256': delivery, 'raw_alert_sha256': sha(body),
                    'episode_sha256': episode, 'representative_delivery_sha256': first,
                    'investigation_started': False, 'source_authenticated': False,
                    'execution_authorized': False, 'transport_peer_authenticated': True}
        require(encoded(decode(proof[name])) == encoded(expected))
    key = sha(('sre.alert-resolution-record/v1:' + ':'.join(map(sha, (firing, plan, resolved)))).encode('ascii'))
    require(proof['resolution-record-key.txt'] == (key + '\n').encode('ascii'))
    require(args.resolution_record.name == 'resolution-' + key)
    # Reuse native firing-plan replay twice with immutable snapshots. The
    # existing verifier also checks resolved membership and end instants.
    with TemporaryDirectory(prefix='sre-episode-review-') as directory:
        root = Path(directory)
        for name, raw in (('firing.json', firing), ('plan.json', plan), ('resolved.json', resolved),
                          ('variant.json', variant), ('variant-plan.json', variant_plan)):
            (root / name).write_bytes(raw)
        common = dict(native_cli=args.native_cli, resolved=root / 'resolved.json', **scope)
        original = verify(SimpleNamespace(firing=root / 'firing.json', plan=root / 'plan.json', **common))
        verify(SimpleNamespace(firing=root / 'variant.json', plan=root / 'variant-plan.json', **common))
    require(encoded(decode(journal['receipt.json'])) == encoded({**original, 'record_sha256': key}))
    return {'schema_version': 'sre.alert-episode-proof-review/v1', 'status': 'STRUCTURALLY_LINKED',
            'episode_sha256': episode, 'representative_delivery_sha256': first,
            'variant_delivery_sha256': second, 'resolution_record_sha256': key,
            'source_authenticated': False, 'root_cause_verified': False, 'recovery_verified': False,
            'retry_authorized': False, 'execution_authorized': False, 'production_eligible': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('episode-proof', 'resolution-record', 'native-cli'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('cluster', 'namespace', 'deployment'):
        parser.add_argument('--' + name, required=True)
    try:
        print(json.dumps(review(parser.parse_args()), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError, subprocess.TimeoutExpired):
        print('UNKNOWN: episode proof rejected', file=sys.stderr)
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
