#!/usr/bin/env python3
"""Loopback-only alert admission preview; optional pinned mutual TLS."""
import argparse
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import stat
import ssl
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

MAX_ALERT = 1 << 20
MAX_PLAN = 16 << 10  # matches the native VerifyPlan limit
MAX_RESOLUTION_DELIVERIES = 128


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
        with os.fdopen(os.open(alert, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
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
            # A prior publication may have returned 503 after rename but
            # before the parent sync. Never acknowledge it until synced.
            sync_dir(spool)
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


def read_delivery(delivery):
    if not private_dir(delivery) or set(p.name for p in delivery.iterdir()) != {'alert.json', 'plan.json'}:
        raise ValueError('invalid selected delivery')
    firing = read_private(delivery / 'alert.json', MAX_ALERT)
    plan = read_private(delivery / 'plan.json', MAX_PLAN)
    digest = hashlib.sha256(firing).hexdigest()
    key = hashlib.sha256((digest + ':' + hashlib.sha256(plan).hexdigest()).encode('ascii')).hexdigest()
    if delivery.name != 'delivery-' + key:
        raise ValueError('selected delivery changed')
    return firing, plan


def find_resolution_delivery(spool, raw, target):
    """Find a unique historical match, never assert that it is active."""
    from alert_resolution import members

    scope = dict(zip(('cluster', 'namespace', 'deployment'), target))
    try:
        wanted = members(raw, scope, 'resolved')
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        return None
    if not private_dir(spool):
        raise ValueError('invalid spool')
    selected = None
    for count, delivery in enumerate(spool.iterdir(), 1):
        if count > MAX_RESOLUTION_DELIVERIES or not re.fullmatch(r'delivery-[0-9a-f]{64}', delivery.name):
            raise ValueError('unreviewable firing inventory')
        firing, _ = read_delivery(delivery)
        if members(firing, scope, 'firing') == wanted:
            if selected is not None:
                raise ValueError('ambiguous firing association')
            selected = delivery
    return selected


def admit_resolution(delivery, journal, native, raw, target):
    # The caller selects one existing delivery. Never release a claim or
    # interpret association as a verified service recovery.
    from alert_resolution import members
    from alert_resolution_journal import record, write

    firing, plan = read_delivery(delivery)
    scope = dict(zip(('cluster', 'namespace', 'deployment'), target))
    # A nonmatching notification is a permanent admission rejection. Storage,
    # plan replay and journal errors remain retryable HTTP 503, not closure.
    original = members(firing, scope, 'firing')
    try:
        if members(raw, scope, 'resolved') != original:
            return 422, {'status': 'REJECTED'}
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        return 422, {'status': 'REJECTED'}
    with TemporaryDirectory(prefix='sre-resolved-http-') as directory:
        stage = Path(directory)
        for name, data in (('firing.json', firing), ('plan.json', plan), ('resolved.json', raw)):
            write(stage / name, data)
        receipt = record(SimpleNamespace(firing=stage / 'firing.json', plan=stage / 'plan.json',
                         resolved=stage / 'resolved.json', journal=journal, native_cli=native, **scope))
    return (202 if receipt['journal_status'] == 'RECORDED' else 200), {
        **receipt, 'investigation_started': False}


def tls_policy(cert_file, key_file, ca_file, client_sha256):
    """Trust one operator-pinned leaf, only after normal client chain validation."""
    if not re.fullmatch(r'[0-9a-f]{64}', client_sha256):
        raise ValueError('client certificate pin must be lowercase SHA-256 hex')
    mode = key_file.lstat().st_mode
    if not stat.S_ISREG(mode) or mode & 0o077:
        raise ValueError('server private key must be a private regular file')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # Unattended startup must never prompt for a private-key passphrase.
    context.load_cert_chain(cert_file, key_file, password=lambda: b"")
    context.load_verify_locations(cafile=ca_file)
    context.verify_mode = ssl.CERT_REQUIRED
    return context, bytes.fromhex(client_sha256)


class PinnedTLSHTTPServer(HTTPServer):
    def __init__(self, address, handler, policy):
        self.context, self.client_pin = policy
        super().__init__(address, handler)

    def get_request(self):
        # Apply a timeout *before* the handshake. Failed authentication must
        # close the socket before any HTTP header, body or planner is read.
        connection, address = super().get_request()
        tls = None
        try:
            connection.settimeout(5)
            tls = self.context.wrap_socket(connection, server_side=True)
            peer = tls.getpeercert(binary_form=True)
            if not peer or not hmac.compare_digest(hashlib.sha256(peer).digest(), self.client_pin):
                raise ssl.SSLError('client certificate pin mismatch')
            return tls, address
        except BaseException:
            (tls or connection).close()
            raise


def make_server(port, spool, native, token, cluster, namespace, deployment, *, policy=None, resolution=None, episode_index=None):
    spool, native = Path(spool).absolute(), Path(native).absolute()
    if (not private_dir(spool) or not native.is_file() or not os.access(native, os.X_OK)
            or not re.fullmatch(r'[!-~]{1,4096}', token) or not all((cluster, namespace, deployment))):
        raise ValueError('invalid receiver configuration')
    if resolution is not None:
        delivery, journal = resolution
        delivery = Path(delivery).absolute() if delivery is not None else None
        journal = Path(journal).absolute()
        if ((delivery is not None and (delivery.parent != spool
                or not re.fullmatch(r'delivery-[0-9a-f]{64}', delivery.name) or not private_dir(delivery)))
                or not private_dir(journal)
                or journal.resolve().is_relative_to(spool.resolve())
                or spool.resolve().is_relative_to(journal.resolve())):
            raise ValueError('invalid resolution configuration')
        resolution = delivery, journal
    indexed = None
    if episode_index is not None:
        if resolution is None or resolution[0] is not None:
            raise ValueError('episode index requires automatic resolution')
        from alert_episode_index import EpisodeIndex
        indexed = EpisodeIndex(episode_index, spool, resolution[1], (cluster, namespace, deployment))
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
                status = None
                if resolution is not None:
                    from alert_resolution import decode
                    try:
                        status = decode(raw).get('status')
                    except (ValueError, TypeError, AttributeError, RecursionError):
                        return reject(422)
                target = (cluster, namespace, deployment)
                if status == 'resolved':
                    delivery, journal = resolution
                    automatic = delivery is None
                    if automatic:
                        if indexed is not None:
                            try:
                                episode = indexed.identity(raw, 'resolved')
                            except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
                                return reject(422)
                            delivery = indexed.representative(episode)
                        else:
                            delivery = find_resolution_delivery(spool, raw, target)
                            if delivery is None:
                                return reject(422)
                    code, body = admit_resolution(delivery, journal, native, raw, target)
                    if automatic and code in (200, 202):
                        body['matched_delivery_sha256'] = delivery.name.removeprefix('delivery-')
                        if indexed is not None:
                            body['episode_sha256'] = episode
                else:
                    if resolution is not None and resolution[0] is None:
                        # A dedicated automatic spool admits only complete all-firing groups.
                        from alert_resolution import members
                        try:
                            members(raw, dict(zip(('cluster', 'namespace', 'deployment'), target)), 'firing')
                        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
                            return reject(422)
                    code, body = admit(spool, native, raw, target)
                    if indexed is not None and code in (200, 202):
                        episode, representative = indexed.bind(raw, body['delivery_sha256'])
                        body.update(episode_sha256=episode, representative_delivery_sha256=representative)
            except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError, subprocess.TimeoutExpired):
                return reject(503)
            # This is a statement about this live transport only. Frozen
            # alert/plan files are not signed and retain source_authenticated=false.
            if code in (200, 202):
                body['transport_peer_authenticated'] = policy is not None
            self.reply(code, body)

    if policy is not None:
        return PinnedTLSHTTPServer(('127.0.0.1', port), Handler, policy)
    return HTTPServer(('127.0.0.1', port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8087)
    for name in ('spool', 'native-cli', 'token-file'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('cluster', 'namespace', 'deployment'):
        parser.add_argument('--' + name, required=True)
    for name in ('tls-cert-file', 'tls-key-file', 'tls-client-ca-file'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--tls-client-sha256', help='pinned SHA-256 of client leaf DER')
    parser.add_argument('--resolution-delivery', type=Path, help='operator-selected existing firing delivery directory')
    parser.add_argument('--resolution-journal', type=Path, help='separate private resolution journal')
    parser.add_argument('--resolution-auto', action='store_true', help='find unique complete historical firing match')
    parser.add_argument('--episode-index', type=Path, help='private local create-only episode index')
    args = parser.parse_args()
    if args.episode_index is not None and not args.resolution_auto:
        parser.error('episode index requires automatic resolution')
    resolution = (args.resolution_delivery, args.resolution_journal)
    if args.resolution_auto:
        if args.resolution_delivery is not None or args.resolution_journal is None:
            parser.error('automatic resolution requires journal and no pinned delivery')
    elif any(value is not None for value in resolution) and not all(resolution):
        parser.error('both resolution options are required together')
    tls_args = (args.tls_cert_file, args.tls_key_file, args.tls_client_ca_file, args.tls_client_sha256)
    if any(value is not None for value in tls_args) and not all(tls_args):
        parser.error('all four mutual TLS options are required together')
    try:
        policy = tls_policy(*tls_args) if all(tls_args) else None
    except (OSError, ValueError):
        parser.error('invalid mutual TLS configuration')
    if args.token_file.lstat().st_mode & 0o077:
        parser.error('token file must be private')
    token = read_private(args.token_file, 4097).decode('ascii').rstrip('\n')
    with make_server(args.port, args.spool, args.native_cli, token, args.cluster,
                     args.namespace, args.deployment, policy=policy,
                     resolution=resolution if args.resolution_auto or all(resolution) else None,
                     episode_index=args.episode_index) as server:
        print(json.dumps({'status': 'LISTENING', 'host': '127.0.0.1',
                          'port': server.server_port, 'mutual_tls': policy is not None}), flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()
