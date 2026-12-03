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
        if args.readiness_followup and [h['hypothesis_id'] for h in projected['hypotheses']] == ['alert-zero-ready-running']:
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
    args = parser.parse_args()
    try:
        print(json.dumps(consume(args), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.TimeoutExpired):
        print('UNKNOWN: alert worker rejected or incomplete; inspect local claim', file=sys.stderr)
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
