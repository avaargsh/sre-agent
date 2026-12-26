#!/usr/bin/env python3
"""Consume one operator-selected local delivery; no automatic retry or writes to Kubernetes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from alert_webhook import private_dir, read_private, sync_dir, MAX_ALERT, MAX_PLAN
import verify_alert_rca
import render_alert_topology_report as topology

MAX_OUTPUT = 16 << 20


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition):
    if not condition:
        raise ValueError('worker binding rejected')


def write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def run(binary, args, stage, output=None):
    result = subprocess.run([str(binary), *map(str, args)], cwd=stage,
                            env={'PATH': os.defpath, 'LANG': 'C.UTF-8',
                                 'PYTHONNOUSERSITE': '1', 'PYTHONSAFEPATH': '1'},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=75)
    require(result.returncode == 0 and len(result.stdout) <= MAX_OUTPUT)
    if output is not None:
        require(bool(result.stdout))
        write(output, result.stdout)


def consume(args):
    service_selection = (args.service, args.service_uid, args.expected_selector, args.expected_target_port)
    if args.topology_followup:
        require(all(type(v) is str and bool(v.strip()) for v in service_selection[:3])
                and type(args.expected_target_port) is int and 1 <= args.expected_target_port <= 65535)
    else:
        require(all(v is None for v in service_selection))
    delivery, results = args.delivery.absolute(), args.results.absolute()
    require(private_dir(delivery.parent) and private_dir(delivery) and private_dir(results))
    require(not results.resolve().is_relative_to(delivery.parent.resolve())
            and not delivery.parent.resolve().is_relative_to(results.resolve()))
    require(set(p.name for p in delivery.iterdir()) == {'alert.json', 'plan.json'})
    raw = read_private(delivery / 'alert.json', MAX_ALERT)
    plan = read_private(delivery / 'plan.json', MAX_PLAN)
    key = sha((sha(raw) + ':' + sha(plan)).encode('ascii'))
    require(delivery.name == 'delivery-' + key)
    for binary in (args.native_cli, args.rca_cli):
        require(binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK))
    dest = results / delivery.name
    require(not dest.exists() and not dest.is_symlink())
    # Durable claim deliberately survives failure/interruption. An operator
    # must inspect it; never silently repeat a potentially completed read.
    claim = results / ('.claim-' + key)
    claim.mkdir(mode=0o700)
    sync_dir(results)
    require(not dest.exists() and not dest.is_symlink())
    with TemporaryDirectory(prefix='.work-', dir=results) as directory:
        stage = Path(directory)
        alert, frozen = stage / 'alert.json', stage / 'plan.json'
        bundle, review, report = (stage / name for name in ('evidence.json', 'review.json', 'rca.json'))
        write(alert, raw)
        write(frozen, plan)
        scope = ['--alert-file', alert, '--plan', frozen, '--cluster', args.cluster,
                 '--namespace', args.namespace, '--deployment', args.deployment]
        kube_profile = ['--kube-api', args.kube_api]
        for name in ('ca_file', 'kube_token_file'):
            value = getattr(args, name)
            if value is not None:
                kube_profile.extend(['--' + name.replace('_', '-'), value.absolute()])
        profile = [*kube_profile, '--prometheus', args.prometheus, '--query', args.query]
        run(args.native_cli, ['investigate-alert', *scope, *profile, '--out', bundle], stage)
        evidence_raw = read_private(bundle, MAX_OUTPUT)
        run(args.native_cli, ['verify-alert-evidence', *scope, '--bundle', bundle,
                              '--expected-query', args.query], stage, review)
        review_raw = read_private(review, MAX_OUTPUT)
        # The native v1 observation remains frozen and has zero hypotheses.
        # Render only a transient derived input; do not copy its digest or
        # allow an offline candidate to become part of the native evidence.
        observation = verify_alert_rca.read(bundle)
        projected = {'incident': observation['incident'], 'evidence': observation['evidence'],
                     'hypotheses': verify_alert_rca.diagnostic_hypotheses(observation)}
        render_input = stage / '.diagnostic-input.json'
        projection_raw = json.dumps(projected, allow_nan=False).encode('utf-8')
        write(render_input, projection_raw)
        run(args.rca_cli, ['render-rca', render_input, '--format', 'json'], stage, report)
        require(read_private(render_input, MAX_OUTPUT) == projection_raw)
        render_input.unlink()
        report_raw = read_private(report, MAX_OUTPUT)
        require(read_private(alert, MAX_ALERT) == raw and read_private(frozen, MAX_PLAN) == plan
                and read_private(bundle, MAX_OUTPUT) == evidence_raw
                and read_private(review, MAX_OUTPUT) == review_raw)
        checked = verify_alert_rca.read(review)
        require(checked['raw_alert_sha256'] == sha(raw) and checked['plan_file_sha256'] == sha(plan))
        verify_alert_rca.verify(verify_alert_rca.read(bundle), checked, verify_alert_rca.read(report),
                                worker_schema=verify_alert_rca.DIAGNOSTIC_WORKER)
        files = {p.name: sha(content) for p, content in ((alert, raw), (frozen, plan),
                 (bundle, evidence_raw), (review, review_raw), (report, report_raw))}
        worker_schema = verify_alert_rca.DIAGNOSTIC_WORKER
        if (args.readiness_followup or args.topology_followup) and [h['hypothesis_id'] for h in projected['hypotheses']] == ['alert-zero-ready-running']:
            # Only the explicit operator flag and deterministic candidate
            # permit this bounded second round. Fail closed on drift or denial;
            # the preexisting durable claim remains for operator inspection.
            followup = stage / verify_alert_rca.FOLLOWUP_FILE
            parent = [*scope, '--bundle', bundle, '--expected-query', args.query]
            run(args.native_cli, ['followup-alert-readiness', *parent, *kube_profile], stage, followup)
            followup_raw = read_private(followup, 1 << 20)
            run(args.native_cli, ['verify-alert-readiness-followup', *parent, '--followup', followup], stage)
            require(read_private(followup, 1 << 20) == followup_raw
                    and read_private(alert, MAX_ALERT) == raw and read_private(frozen, MAX_PLAN) == plan
                    and read_private(bundle, MAX_OUTPUT) == evidence_raw and read_private(review, MAX_OUTPUT) == review_raw
                    and read_private(report, MAX_OUTPUT) == report_raw)
            verify_alert_rca.check_followup(observation, verify_alert_rca.read(followup))
            files[followup.name] = sha(followup_raw)
            worker_schema = verify_alert_rca.FOLLOWUP_WORKER
            if args.topology_followup:
                ownership = stage / 'ownership.json'
                service = stage / 'service-topology.json'
                linked = [*parent, '--followup', followup]
                run(args.native_cli, ['followup-alert-ownership', *linked, *kube_profile], stage, ownership)
                ownership_raw = read_private(ownership, 1 << 20)
                # Verify the exact ownership parent before starting round four.
                run(args.native_cli, ['verify-alert-ownership-followup', *linked, '--ownership', ownership], stage)
                require(read_private(ownership, 1 << 20) == ownership_raw)
                selection = ['--service', args.service, '--service-uid', args.service_uid,
                             '--expected-target-port', args.expected_target_port,
                             '--expected-selector', args.expected_selector]
                run(args.native_cli, ['followup-alert-service', *linked, '--ownership', ownership,
                                      *selection, *kube_profile], stage, service)
                service_raw = read_private(service, 1 << 20)
                inputs = {'alert.json': raw, 'plan.json': plan, 'evidence.json': evidence_raw,
                          'review.json': review_raw, 'rca.json': report_raw,
                          followup.name: followup_raw, ownership.name: ownership_raw, service.name: service_raw}
                # Reuse the offline report renderer's complete binding/replay.
                # Do not embed a receipt digest in a report that the receipt hashes.
                projected_report = topology.project(inputs, worker_bound=True)
                topology.native_verify(argparse.Namespace(**vars(args), expected_query=args.query), inputs)
                require(all(read_private(stage / name, topology.TOPOLOGY_LIMITS[name]) == data
                            for name, data in inputs.items()))
                report_bytes = topology.encode(projected_report)
                require(len(report_bytes) <= topology.WORKER_LIMITS[topology.REPORT_FILE])
                write(stage / topology.REPORT_FILE, report_bytes)
                files.update({ownership.name: sha(ownership_raw), service.name: sha(service_raw),
                              topology.REPORT_FILE: sha(report_bytes)})
                worker_schema = verify_alert_rca.TOPOLOGY_WORKER
        receipt = {'schema_version': worker_schema, 'status': 'REVIEWED', 'delivery_sha256': key,
                   'files': files, 'source_authenticated': False, 'root_cause_verified': False,
                   'recovery_verified': False, 'execution_authorized': False}
        write(stage / 'receipt.json', (json.dumps(receipt, sort_keys=True) + '\n').encode())
        for path in stage.iterdir():
            require(path.name in {*files, 'receipt.json'})
            path.chmod(0o600)
            with path.open('rb') as stream:
                os.fsync(stream.fileno())
        sync_dir(stage)
        require(not dest.exists() and not dest.is_symlink())
        os.rename(stage, dest)
        sync_dir(results)
    claim.rmdir()
    sync_dir(results)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('delivery', 'results', 'native-cli', 'rca-cli'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('cluster', 'namespace', 'deployment', 'kube-api', 'prometheus', 'query'):
        parser.add_argument('--' + name, required=True)
    for name in ('ca-file', 'kube-token-file'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--readiness-followup', action='store_true', help='opt in to one bounded second read-only round for the zero-ready-running candidate')
    parser.add_argument('--topology-followup', action='store_true',
                        help='opt in to readiness, ownership and Service topology for the zero-ready-running candidate')
    for name in ('service', 'service-uid', 'expected-selector'):
        parser.add_argument('--' + name)
    parser.add_argument('--expected-target-port', type=int)
    args = parser.parse_args()
    try:
        print(json.dumps(consume(args), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError, subprocess.TimeoutExpired):
        print('UNKNOWN: alert worker rejected or incomplete; inspect local claim', file=sys.stderr)
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
