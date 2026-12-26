"""Real loopback HTTP requests; the native planner is a deliberate test double."""
import hashlib
import http.client
import importlib.util
import json
from pathlib import Path
import sys
import threading

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'demo/go-observe/alert_webhook.py'


@pytest.fixture
def receiver(tmp_path):
    spec = importlib.util.spec_from_file_location('alert_webhook', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    spool = tmp_path / 'spool'
    spool.mkdir(mode=0o700)
    planner = tmp_path / 'planner'
    planner.write_text(f'#!{sys.executable}\n' + '''import json, pathlib, sys
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
raw = pathlib.Path(args['--file']).read_bytes()
if json.loads(raw).get('status') != 'firing': sys.exit(3)
pathlib.Path(args['--out']).write_text(json.dumps({'target': args['--namespace'], 'status': 'READ_ONLY_CANDIDATE'}))
''')
    planner.chmod(0o700)
    server = module.make_server(0, spool, planner, 'test-secret', 'lab', 'demo', 'checkout')
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, spool
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def post(server, raw, token='test-secret', path='/alerts', content_type='application/json'):
    conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=10)
    try:
        if len(raw) > 1 << 20:
            # Send only headers: the server must reject before reading the body.
            conn.putrequest('POST', path)
            conn.putheader('Authorization', 'Bearer ' + token)
            conn.putheader('Content-Type', content_type)
            conn.putheader('Content-Length', str(len(raw)))
            conn.endheaders()
        else:
            conn.request('POST', path, raw, {'Authorization': 'Bearer ' + token, 'Content-Type': content_type})
        response = conn.getresponse()
        return response.status, json.loads(response.read())
    finally:
        conn.close()


def test_preserves_exact_bytes_and_coalesces(receiver):
    server, spool = receiver
    raw = b'{ "status": "firing" }\n'
    first, claim = post(server, raw)
    second, replay = post(server, raw)
    assert (first, second) == (202, 200)
    assert claim['status'] == 'ACCEPTED' and replay['status'] == 'REUSED'
    assert claim['delivery_sha256'] == replay['delivery_sha256']
    assert claim['raw_alert_sha256'] == hashlib.sha256(raw).hexdigest()
    assert claim['investigation_started'] is claim['source_authenticated'] is False
    assert claim['transport_peer_authenticated'] is replay['transport_peer_authenticated'] is False
    dirs = list(spool.iterdir())
    assert len(dirs) == 1 and (dirs[0] / 'alert.json').read_bytes() == raw
    assert (dirs[0] / 'plan.json').is_file()


@pytest.mark.parametrize('raw,token,path,content_type,expected', [
    (b'{"status":"firing"}', 'wrong', '/alerts', 'application/json', 401),
    (b'{"status":"firing"}', 'test-secret', '/other', 'application/json', 404),
    (b'{"status":"firing"}', 'test-secret', '/alerts', 'text/plain', 415),
    (b'{"status":"resolved"}', 'test-secret', '/alerts', 'application/json', 422),
    pytest.param(b'x' * ((1 << 20) + 1), 'test-secret', '/alerts', 'application/json', 413, id='oversized'),
])
def test_rejected_delivery_leaves_no_artifacts(receiver, raw, token, path, content_type, expected):
    server, spool = receiver
    status, _ = post(server, raw, token, path, content_type)
    assert status == expected
    assert not list(spool.iterdir())


def test_corrupt_existing_delivery_fails_closed(receiver):
    server, spool = receiver
    raw = b'{"status":"firing"}'
    assert post(server, raw)[0] == 202
    path = next(spool.iterdir()) / 'alert.json'
    path.write_bytes(b'changed')
    assert post(server, raw)[0] == 503
    assert path.read_bytes() == b'changed'
