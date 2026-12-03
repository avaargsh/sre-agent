#!/usr/bin/env python3
"""Loopback-only alert admission preview; no investigation or cluster access."""
import argparse
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import TemporaryDirectory

MAX_ALERT = 1 << 20
MAX_PLAN = 1 << 20


def private_dir(path):
    mode = path.lstat().st_mode
    return stat.S_ISDIR(mode) and not mode & 0o077


def read_private(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('invalid file')
        raw = stream.read(limit + 1)
        if not 0 < len(raw) <= limit:
            raise ValueError('invalid file size')
        return raw


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def admit(spool, native, raw, target):
    # Single local receiver, private operator-owned spool. The native plan
    # admits scope; the body never selects endpoints, credentials or commands.
    with TemporaryDirectory(prefix='.incoming-', dir=spool) as directory:
        stage = Path(directory)
        alert, plan = stage / 'alert.json', stage / 'plan.json'
        with alert.open('xb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        result = subprocess.run([str(native), 'plan-alert', '--file', str(alert),
                                 '--cluster', target[0], '--namespace', target[1],
                                 '--deployment', target[2], '--out', str(plan)],
                                cwd=stage, env={'PATH': os.defpath, 'LANG': 'C.UTF-8'},
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=10)
        if result.returncode == 3:
            return 422, {'status': 'REJECTED'}
        if result.returncode != 0:
            raise ValueError('planner unavailable')
        planned = read_private(plan, MAX_PLAN)
        if read_private(alert, MAX_ALERT) != raw:
            raise ValueError('planner modified alert')
        digest = hashlib.sha256(raw).hexdigest()
        key = hashlib.sha256((digest + ':' + hashlib.sha256(planned).hexdigest()).encode('ascii')).hexdigest()
        dest = spool / ('delivery-' + key)
        if dest.exists() or dest.is_symlink():
            if (not private_dir(dest) or set(p.name for p in dest.iterdir()) != {'alert.json', 'plan.json'}
                    or read_private(dest / 'alert.json', MAX_ALERT) != raw
                    or read_private(dest / 'plan.json', MAX_PLAN) != planned):
                raise ValueError('existing delivery differs')
            status, code = 'REUSED', 200
        else:
            for path in (alert, plan):
                path.chmod(0o600)
                with path.open('rb') as stream:
                    os.fsync(stream.fileno())
            sync_dir(stage)
            os.rename(stage, dest)
            sync_dir(spool)
            status, code = 'ACCEPTED', 202
        return code, {'status': status, 'delivery_sha256': key, 'raw_alert_sha256': digest,
                      'investigation_started': False, 'source_authenticated': False,
                      'execution_authorized': False}


def make_server(port, spool, native, token, cluster, namespace, deployment):
    spool, native = Path(spool).absolute(), Path(native).absolute()
    if (not private_dir(spool) or not native.is_file() or not os.access(native, os.X_OK)
            or not re.fullmatch(r'[!-~]{1,4096}', token) or not all((cluster, namespace, deployment))):
        raise ValueError('invalid receiver configuration')
    expected = ('Bearer ' + token).encode('ascii')

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def log_message(self, *_):
            pass

        def reply(self, code, body):
            raw = json.dumps(body).encode('ascii')
            self.close_connection = True
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            def reject(code):
                self.reply(code, {'status': 'REJECTED'})
            if self.path != '/alerts':
                return reject(404)
            auth = self.headers.get_all('Authorization', [])
            if len(auth) != 1 or not hmac.compare_digest(auth[0].encode('latin-1'), expected):
                return reject(401)
            types = self.headers.get_all('Content-Type', [])
            if len(types) != 1 or self.headers.get_content_type() != 'application/json':
                return reject(415)
            lengths = self.headers.get_all('Content-Length', [])
            if self.headers.get_all('Transfer-Encoding') or len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,10}', lengths[0]):
                return reject(400)
            size = int(lengths[0])
            if size > MAX_ALERT:
                return reject(413)
            if size == 0:
                return reject(400)
            try:
                raw = self.rfile.read(size)
                if len(raw) != size:
                    return reject(400)
                code, body = admit(spool, native, raw, (cluster, namespace, deployment))
            except (OSError, ValueError, subprocess.TimeoutExpired):
                return reject(503)
            self.reply(code, body)

    return HTTPServer(('127.0.0.1', port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8087)
    for name in ('spool', 'native-cli', 'token-file'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('cluster', 'namespace', 'deployment'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    if args.token_file.lstat().st_mode & 0o077:
        parser.error('token file must be private')
    token = read_private(args.token_file, 4097).decode('ascii').rstrip('\n')
    with make_server(args.port, args.spool, args.native_cli, token, args.cluster,
                     args.namespace, args.deployment) as server:
        server.serve_forever()


if __name__ == '__main__':
    main()
