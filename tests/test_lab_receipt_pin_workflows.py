"""Run the actual CI pin/check shell blocks without requiring a Kind cluster."""
import hashlib
import os
from pathlib import Path
import re
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
CASES = [('go-invalid-config-kind.yml', 'config-lab', 'invalid-config-proof'),
         ('go-wrong-port-kind.yml', 'wrong-port', 'wrong-port-proof'),
         ('go-pod-memory-kind.yml', 'memory-lab', 'memory-proof'),
         ('go-pod-liveness-kind.yml', 'liveness-lab', 'liveness-proof')]


def block(text, name):
    step = text.split('      - name: ' + name + '\n', 1)[1].split('\n      - ', 1)[0]
    body = step.split('        run: |\n', 1)[1]
    return '\n'.join(line[10:] for line in body.splitlines() if line.startswith('          '))


def shell(code, env):
    return subprocess.run(['bash', '-c', code], env={**os.environ, **env},
                          capture_output=True, text=True, timeout=5)


@pytest.mark.parametrize('workflow,job,folder', CASES)
def test_producer_pin_and_download_rejection(tmp_path, workflow, job, folder):
    source = (ROOT / '.github/workflows' / workflow).read_text()
    assert 'receipt_sha256: ${{ steps.pin.outputs.receipt_sha256 }}' in source
    assert 'RECEIPT_PIN: ${{ needs.' + job + '.outputs.receipt_sha256 }}' in source
    produce = block(source, 'Pin completed lab receipt')
    check = block(source, 'Verify downloaded receipt against producer pin')
    directory = tmp_path / folder
    directory.mkdir()
    receipt = directory / 'receipt.json'
    output = tmp_path / 'outputs'
    env = {'RUNNER_TEMP': str(tmp_path), 'GITHUB_OUTPUT': str(output)}
    assert shell(produce, env).returncode != 0
    raw = b'{"source_authenticated":false}\n'
    receipt.write_bytes(raw)
    assert shell(produce, env).returncode == 0
    pin = hashlib.sha256(raw).hexdigest()
    assert output.read_text() == 'receipt_sha256=' + pin + '\n'
    assert shell(check, {**env, 'RECEIPT_PIN': pin}).returncode == 0
    for bad in ('', '0'*64, pin.upper(), 'not a digest'):
        assert shell(check, {**env, 'RECEIPT_PIN': bad}).returncode != 0
    receipt.write_bytes(b'{"source_authenticated":true}\n')
    assert shell(check, {**env, 'RECEIPT_PIN': pin}).returncode != 0
    receipt.unlink()
    original = tmp_path / 'original.json'
    original.write_bytes(raw)
    receipt.symlink_to(original)
    assert shell(check, {**env, 'RECEIPT_PIN': pin}).returncode != 0
    assert shell(produce, env).returncode != 0
    assert source.index('Verify downloaded receipt against producer pin') < source.index('cmp "$RUNNER_TEMP/')
    assert re.search(r'test "\$\(sha256sum .*review\.json" \| cut -d \' \' -f1\)" = "\$RECEIPT_PIN"', source)
