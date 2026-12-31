"""Real local process tests; no Kubernetes or kubelet acceptance claim."""
import json
import select
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

import pytest

APP = Path(__file__).resolve().parents[1] / 'demo/go-observe/invalid_app_config.py'
ERROR = b'SRE_CONFIG_INVALID\n'


def command(config):
    return [sys.executable, str(APP), '--config', str(config), '--port', '0']


@contextmanager
def healthy(config):
    with subprocess.Popen(command(config), stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            assert select.select([proc.stdout], [], [], 5)[0], 'app startup timed out'
            line = proc.stdout.readline().decode('ascii').strip()
            assert line.startswith('READY '), line
            port = int(line.split()[1])
            assert 0 < port <= 65535
            opener = build_opener(ProxyHandler({}))
            with opener.open(f'http://127.0.0.1:{port}/healthz', timeout=3) as response:
                assert response.status == 200
                assert response.read() == b'sre-config-ok\n'
            assert proc.poll() is None
            yield
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


def test_real_config_fault_and_recovery(tmp_path):
    config = tmp_path / 'config.json'
    config.write_text('{"log_level":"INFO"}')
    with healthy(config):
        pass
    config.write_text('{"log_level":"INVALID"}')
    result = subprocess.run(command(config), capture_output=True, timeout=5)
    assert result.returncode == 78
    assert result.stdout == b''
    assert result.stderr == ERROR
    config.write_text('{"log_level":"INFO"}')
    with healthy(config):
        pass


@pytest.mark.parametrize('payload', [
    b'{', b'[]', b'{}', b'{"log_level":true}', b'{"log_level":7}',
    b'{"log_level":"INFO","log_level":"INFO"}',
    b'{"log_level":"INFO","secret":"DO_NOT_PRINT"}',
    b'{"log_level":"DO_NOT_PRINT"}', b'{"log_level":NaN}',
    b'\xff', b' ' * 4097,
])
def test_invalid_config_rejected_without_value_leak(tmp_path, payload):
    config = tmp_path / 'config.json'
    config.write_bytes(payload)
    result = subprocess.run(command(config), capture_output=True, timeout=5)
    assert result.returncode == 78
    assert result.stdout == b''
    assert result.stderr == ERROR


def test_missing_file_distinct_from_invalid_value(tmp_path):
    result = subprocess.run(command(tmp_path / 'missing.json'), capture_output=True, timeout=5)
    assert result.returncode == 78
    assert result.stdout == b''
    assert result.stderr == b'SRE_CONFIG_UNREADABLE\n'


@pytest.mark.parametrize('level', ['DEBUG', 'INFO', 'WARN', 'ERROR'])
def test_supported_config_levels(tmp_path, level):
    config = tmp_path / 'config.json'
    config.write_text(json.dumps({'log_level': level}))
    with healthy(config):
        pass


def test_config_validation_precedes_socket_bind(tmp_path):
    import socket
    config = tmp_path / 'config.json'
    config.write_text('{"log_level":"INVALID"}')
    with socket.socket() as occupied:
        occupied.bind(('127.0.0.1', 0))
        occupied.listen(1)
        port = occupied.getsockname()[1]
        result = subprocess.run([*command(config)[:-1], str(port)], capture_output=True, timeout=5)
    assert result.returncode == 78
    assert result.stdout == b''
    assert result.stderr == ERROR


def test_projected_configmap_symlink(tmp_path):
    # Mimic the kubelet atomic-writer directory/symlink layout locally.
    payload = tmp_path / '..2026-fixture'
    payload.mkdir()
    (payload / 'config.json').write_text('{"log_level":"INFO"}')
    (tmp_path / '..data').symlink_to(payload.name, target_is_directory=True)
    config = tmp_path / 'config.json'
    config.symlink_to('..data/config.json')
    with healthy(config):
        pass


def test_non_regular_config_rejected_without_blocking(tmp_path):
    import os
    config = tmp_path / 'config.fifo'
    os.mkfifo(config)
    result = subprocess.run(command(config), capture_output=True, timeout=5)
    assert result.returncode == 78
    assert result.stdout == b''
    assert result.stderr == b'SRE_CONFIG_UNREADABLE\n'
