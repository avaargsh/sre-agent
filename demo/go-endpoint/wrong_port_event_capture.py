"""Collect and replay the wrong-port Event supplement using existing native commands."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlencode, urlsplit

from wrong_port_event import MAX_RAW, decode, event_facts, read, read_bytes, review
from wrong_port_witness import inspect_phase, require

FILES = {'observer.json', 'admin.json', 'native-report.json'}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def run(args, data=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=35)
    require(result.returncode == 0 and 0 < len(result.stdout) <= MAX_RAW, 'native or admin read rejected')
    return result.stdout


def target(phase):
    pod = phase['pod']
    name, uid = pod['metadata']['name'], pod['metadata']['uid']
    require(all(type(v) is str and re.fullmatch(r'[A-Za-z0-9._-]{1,253}', v) for v in (name, uid)), 'invalid target')
    return ['--namespace', 'golden-demo', '--pod', name, '--uid', uid]


def native_report(native, phase, raw, runner):
    result = runner([native, 'replay-events', *target(phase), '--sha256', digest(raw)], raw)
    require(type(decode(result)) is dict, 'invalid native report')
    return result


def capture(phase, output, native, api, ca, token, admin, runner=run):
    inspect_phase(phase, 'during')
    parsed = urlsplit(api)
    require(parsed.scheme == 'https' and parsed.hostname and not parsed.username and not parsed.password and
            not parsed.query and not parsed.fragment and parsed.path in ('', '/'), 'HTTPS API origin required')
    require(not os.path.lexists(output), 'output already exists')
    args = target(phase)
    observed = runner([native, 'capture-events', *args, '--kube-api', api,
                       '--ca-file', ca, '--kube-token-file', token])
    obj = decode(observed)
    rv = obj['metadata']['resourceVersion']
    require(type(rv) is str and 0 < len(rv) <= 256 and rv != '0', 'invalid EventList version')
    uid = phase['pod']['metadata']['uid']
    query = urlencode({'fieldSelector': 'involvedObject.uid=' + uid, 'limit': 128,
                       'resourceVersion': rv, 'resourceVersionMatch': 'Exact'})
    independent = runner(['kubectl', '--kubeconfig', admin, '--request-timeout=15s', 'get', '--raw',
                          '/api/v1/namespaces/golden-demo/events?' + query])
    event_facts(phase['pod'], obj, decode(independent))
    report = native_report(native, phase, observed, runner)
    # Nothing is published until all independent checks have completed.
    # Caller supplies a private output parent. mkdir and xb prohibit replacement.
    output.mkdir(mode=0o700)
    written = []
    try:
        for name, payload in [('observer.json', observed), ('admin.json', independent), ('native-report.json', report)]:
            path = output / name
            with path.open('xb') as stream:
                written.append(path)
                os.fchmod(stream.fileno(), 0o600)
                stream.write(payload)
    except OSError:
        for path in written:
            path.unlink()
        output.rmdir()
        raise


def replay(parent, directory, native, runner=run):
    require(not directory.is_symlink() and {p.name for p in directory.iterdir()} == FILES, 'wrong Event artifact inventory')
    raw = {name: read_bytes(directory / name) for name in FILES}
    result = review(parent, decode(raw['observer.json']), decode(raw['admin.json']))
    require(native_report(native, parent['during'], raw['observer.json'], runner) == raw['native-report.json'], 'native report differs')
    require(all(read_bytes(directory / name) == data for name, data in raw.items()), 'Event evidence changed during replay')
    return dict(result, native_report_replayed=True, source_sha256={name: digest(data) for name, data in sorted(raw.items())})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    collect = sub.add_parser('capture')
    collect.add_argument('--phase', required=True)
    collect.add_argument('--out', type=Path, required=True)
    for flag in ('native', 'api', 'ca', 'token', 'admin'):
        collect.add_argument('--' + flag, required=True)
    verify = sub.add_parser('replay')
    verify.add_argument('--parent', required=True)
    verify.add_argument('--directory', type=Path, required=True)
    verify.add_argument('--native', required=True)
    args = parser.parse_args()
    try:
        if args.action == 'capture':
            phase, _ = read(args.phase)
            capture(phase, args.out, args.native, args.api, args.ca, args.token, args.admin)
        else:
            parent, sha = read(args.parent)
            result = replay(parent, args.directory, args.native)
            result['parent_sha256'] = sha
            print(json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RecursionError, subprocess.SubprocessError):
        print('UNKNOWN: wrong-port Event capture or replay rejected', file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main())
