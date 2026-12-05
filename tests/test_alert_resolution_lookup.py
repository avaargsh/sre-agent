"""Bounded automatic association against local firing history, not incident closure."""
import copy
import http.client
import hashlib
import json
from pathlib import Path
import sys
import ssl
import subprocess
import threading

import pytest

DEMO = Path(__file__).resolve().parents[1] / 'demo/go-observe'
sys.path.insert(0, str(DEMO))
import alert_webhook
sys.path.remove(str(DEMO))


def tls_contexts(root):
    def openssl(*args):
        subprocess.run(['openssl', *args], cwd=root, check=True, capture_output=True, timeout=20)
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=resolution-test-ca', '-keyout', 'ca.key', '-out', 'ca.pem',
            '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    for name, extension in (('server', 'extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n'),
                            ('client', 'extendedKeyUsage=clientAuth\n')):
        openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + name,
                '-keyout', name + '.key', '-out', name + '.csr')
        (root / (name + '.ext')).write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n' + extension)
        openssl('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
                '-CAcreateserial', '-days', '1', '-extfile', name + '.ext', '-out', name + '.pem')
        (root / (name + '.key')).chmod(0o600)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / 'client.pem').read_text())).hexdigest()
    policy = alert_webhook.tls_policy(root / 'server.pem', root / 'server.key', root / 'ca.pem', pin)
    client = ssl.create_default_context(cafile=root / 'ca.pem')
    client.load_cert_chain(root / 'client.pem', root / 'client.key')
    return policy, client


@pytest.mark.parametrize('mode', ['match', 'historical', 'missing', 'ambiguous', 'corrupt', 'bounded', 'mtls'])
def test_lookup(tmp_path, monkeypatch, mode):
    monkeypatch.syspath_prepend(str(DEMO))
    spool, journal = tmp_path / 'spool', tmp_path / 'journal'
    spool.mkdir(mode=0o700)
    journal.mkdir(mode=0o700)
    target = {'cluster': 'lab', 'namespace': 'demo', 'deployment': 'checkout'}
    old = {'status': 'firing', 'groupKey': 'g1', 'truncatedAlerts': 0, 'commonLabels': target,
           'alerts': [{'status': 'firing', 'fingerprint': 'a'*16, 'labels': target,
                       'startsAt': '2026-01-01T00:00:00.000000001Z'}]}
    new = copy.deepcopy(old)
    new['alerts'][0]['startsAt'] = '2026-01-01T00:02:00Z'
    resolved = copy.deepcopy(old)
    resolved['status'] = resolved['alerts'][0]['status'] = 'resolved'
    resolved['alerts'][0]['endsAt'] = '2026-01-01T00:01:00Z'
    native = tmp_path / 'native'
    native.write_text(f'#!{sys.executable}\n' + '''import json, pathlib, sys
assert sys.argv[1] == 'plan-alert'
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
if json.loads(pathlib.Path(args['--file']).read_bytes())['status'] != 'firing': sys.exit(3)
if args['--out'] == '-': print('canonical plan')
else: pathlib.Path(args['--out']).write_bytes(b'canonical plan\\n')
''')
    native.chmod(0o700)
    policy, client = tls_contexts(tmp_path) if mode == 'mtls' else (None, None)
    with alert_webhook.make_server(0, spool, native, 'token', *target.values(),
                                   resolution=(None, journal), policy=policy) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def post(obj):
            conn = (http.client.HTTPSConnection('127.0.0.1', server.server_port, context=client, timeout=10)
                    if client else http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=10))
            try:
                conn.request('POST', '/alerts', json.dumps(obj).encode(), {'Authorization': 'Bearer token', 'Content-Type': 'application/json'})
                response = conn.getresponse()
                return response.status, json.loads(response.read())
            finally:
                conn.close()
        try:
            if mode != 'missing':
                status, firing = post(old)
                assert status == 202
            if mode in ('historical', 'bounded'):
                assert post(new)[0] == 202
            if mode == 'ambiguous':
                variant = {**old, 'commonAnnotations': {'summary': 'changed'}}
                assert post(variant)[0] == 202
            if mode == 'corrupt':
                (spool / ('delivery-' + firing['delivery_sha256']) / 'plan.json').write_bytes(b'changed')
            if mode == 'bounded':
                monkeypatch.setattr(alert_webhook, 'MAX_RESOLUTION_DELIVERIES', 1)
            before = {p.name: {f.name: f.read_bytes() for f in p.iterdir()} for p in spool.iterdir()}
            status, receipt = post(resolved)
            if mode in ('match', 'historical', 'mtls'):
                assert status == 202
                assert receipt['matched_delivery_sha256'] == firing['delivery_sha256']
                assert receipt['transport_peer_authenticated'] is (mode == 'mtls')
                assert receipt['source_authenticated'] is False
                assert receipt['recovery_verified'] is receipt['execution_authorized'] is False
                assert post(resolved)[0] == 200
                (entry,) = journal.iterdir()
                assert json.loads((entry / 'firing.json').read_bytes()) == old
            else:
                assert status == (422 if mode == 'missing' else 503)
                assert not list(journal.iterdir())
            assert {p.name: {f.name: f.read_bytes() for f in p.iterdir()} for p in spool.iterdir()} == before
        finally:
            server.shutdown()
            thread.join(5)
