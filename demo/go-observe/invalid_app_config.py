"""Disposable non-secret application configuration failure fixture.

Validate before opening a listener. Exit 78 and emit only fixed error codes;
never echo config values, paths or parser exceptions. Local process tests do
not establish kubelet behavior or production causality.
"""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import stat
import sys

MAX_CONFIG = 4096
LEVELS = ('DEBUG', 'INFO', 'WARN', 'ERROR')


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate key')
    return obj


def reject_constant(_):
    raise ValueError('nonfinite JSON')


def load_config(path):
    # Follow projected ConfigMap symlinks, but never read a FIFO or device.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError('not a regular config file')
        raw = stream.read(MAX_CONFIG + 1)
    if not 0 < len(raw) <= MAX_CONFIG:
        raise ValueError('invalid config length')
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                     parse_constant=reject_constant)
    if (type(obj) is not dict or set(obj) != {'log_level'} or
            type(obj['log_level']) is not str or obj['log_level'] not in LEVELS):
        raise ValueError('invalid config schema')
    return obj


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/healthz':
            self.send_response(404)
            self.end_headers()
            return
        body = b'sre-config-ok\n'
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    parser.add_argument('--bind', choices=('127.0.0.1', '0.0.0.0'), default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8080)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error('port outside valid range')
    try:
        load_config(args.config)
    except OSError:
        print('SRE_CONFIG_UNREADABLE', file=sys.stderr)
        return 78
    except (ValueError, RecursionError):
        print('SRE_CONFIG_INVALID', file=sys.stderr)
        return 78
    with HTTPServer((args.bind, args.port), HealthHandler) as server:
        print(f'READY {server.server_port}', flush=True)
        server.serve_forever()
    return 0


if __name__ == '__main__':
    sys.exit(main())
