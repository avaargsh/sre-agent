"""Real local HTTP and competing worker processes; native CLI is a test double."""
import http.client
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

import pytest

DEMO = Path(__file__).resolve().parents[1] / 'demo/go-observe'
sys.path.insert(0, str(DEMO))
import alert_webhook
from alert_status import inspect
sys.path.remove(str(DEMO))


@pytest.mark.parametrize('interrupted', [False, True])
def test_admitted_delivery_excludes_competing_consumers(tmp_path, interrupted):
    spool, results = tmp_path / 'spool', tmp_path / 'results'
    spool.mkdir(mode=0o700)
    results.mkdir(mode=0o700)
    calls, release = tmp_path / 'calls', tmp_path / 'release'
    binary = tmp_path / 'fake-cli'
    binary.write_text(f'#!{sys.executable}\nCALLS = {str(calls)!r}\nRELEASE = {str(release)!r}\n' + '''import json, pathlib, sys, time
cmd = sys.argv[1]
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
if cmd == 'plan-alert':
    pathlib.Path(args['--out']).write_text(json.dumps({'status': 'READ_ONLY_CANDIDATE'}))
elif cmd == 'investigate-alert':
    with open(CALLS, 'a') as stream: stream.write('investigate\\n')
    deadline = time.monotonic() + 20
    while not pathlib.Path(RELEASE).exists():
        if time.monotonic() > deadline: sys.exit(3)
        time.sleep(.02)
    sys.exit(3)
else: sys.exit(2)
''')
    binary.chmod(0o700)
    raw = b'{"status":"firing"}\n'
    with alert_webhook.make_server(0, spool, binary, 'test-token', 'lab', 'demo', 'checkout') as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
            try:
                conn.request('POST', '/alerts', raw, {'Authorization': 'Bearer test-token', 'Content-Type': 'application/json'})
                response = conn.getresponse()
                admission = json.loads(response.read())
                assert response.status == 202
            finally:
                conn.close()
        finally:
            server.shutdown()
            thread.join(5)
    key = admission['delivery_sha256']
    delivery = spool / ('delivery-' + key)
    dest = results / delivery.name
    claim = results / ('.claim-' + key)
    assert inspect(delivery, results) == ('PENDING', key)
    args = [sys.executable, str(DEMO / 'alert_worker.py'), '--delivery', str(delivery), '--results', str(results),
            '--native-cli', str(binary), '--rca-cli', str(binary), '--cluster', 'lab',
            '--namespace', 'demo', '--deployment', 'checkout', '--kube-api', 'http://127.0.0.1:1',
            '--prometheus', 'http://127.0.0.1:2', '--query', 'up']
    # Separate process group so interruption affects only this test's children.
    first = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        deadline = time.monotonic() + 10
        while not calls.exists() or calls.read_text() != 'investigate\n':
            assert first.poll() is None and time.monotonic() < deadline
            time.sleep(.02)
        assert claim.is_dir() and not dest.exists()
        assert inspect(delivery, results) == ('HOLD', key)
        second = subprocess.run(args, capture_output=True, timeout=10)
        assert second.returncode == 3 and not second.stdout
        assert calls.read_text() == 'investigate\n' and not dest.exists()
        if interrupted:
            os.killpg(first.pid, signal.SIGKILL)
        else:
            release.touch()
        stdout, _ = first.communicate(timeout=10)
        assert first.returncode == (-signal.SIGKILL if interrupted else 3)
        assert not stdout and claim.is_dir() and not dest.exists()
        assert inspect(delivery, results) == ('HOLD', key)
        retry = subprocess.run(args, capture_output=True, timeout=10)
        assert retry.returncode == 3 and not retry.stdout
        assert calls.read_text() == 'investigate\n'
        assert inspect(delivery, results) == ('HOLD', key)
        assert (delivery / 'alert.json').read_bytes() == raw
    finally:
        if first.poll() is None:
            os.killpg(first.pid, signal.SIGKILL)
            first.communicate(timeout=10)
