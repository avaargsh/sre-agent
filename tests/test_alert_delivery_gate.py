"""Local synthetic receipts; the Kind workflow owns live execution."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'demo/go-observe/verify_alert_delivery.py'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize('fault', [None, 'status', 'freshness', 'key', 'bundle_bytes',
                                  'binding', 'alert', 'plan', 'authority', 'path'])
def test_delivery_gate(tmp_path, fault):
    store = tmp_path / 'store'
    store.mkdir(mode=0o700)
    alert, plan = tmp_path / 'alert.json', tmp_path / 'plan.json'
    alert.write_bytes(b'original alert\n')
    plan.write_bytes(b'original plan\n')
    key = 'a' * 64
    path = store / f'delivery-{key}.json'
    bundle = {'incident': {'incident_id': 'alert-1'}, 'metadata': {'bundle_sha256': 'b' * 64}}
    path.write_text(json.dumps(bundle))
    binding = {'schema_version': 'sre.alert-delivery/v1', 'delivery_key': key,
               'incident_id': 'alert-1', 'raw_alert_sha256': sha(alert.read_bytes()),
               'plan_file_sha256': sha(plan.read_bytes()), 'bundle_sha256': 'b' * 64,
               'bundle_file_sha256': sha(path.read_bytes())}
    marker = store / f'delivery-{key}.binding.json'
    marker.write_text(json.dumps(binding))
    first = {**binding, 'status': 'COLLECTED', 'bundle_path': str(path), 'fresh_observation': True,
             'source_authenticated': False, 'authorizes_execution': False,
             'root_cause_verified': False, 'recovery_verified': False}
    second = {**first, 'status': 'REUSED', 'fresh_observation': False}
    if fault == 'status': second['status'] = 'COLLECTED'
    elif fault == 'freshness': second['fresh_observation'] = 0
    elif fault == 'key': second['delivery_key'] = 'c' * 64
    elif fault == 'bundle_bytes': path.write_bytes(path.read_bytes() + b' ')
    elif fault == 'binding': marker.write_text('{}')
    elif fault == 'alert': alert.write_bytes(b'changed')
    elif fault == 'plan': plan.write_bytes(b'changed')
    elif fault == 'authority': second['root_cause_verified'] = True
    elif fault == 'path': second['bundle_path'] = str(tmp_path / 'other.json')
    receipts = [tmp_path / 'first.json', tmp_path / 'second.json']
    for file, data in zip(receipts, (first, second)):
        file.write_text(json.dumps(data))
    out = tmp_path / 'evidence.json'
    result = subprocess.run([sys.executable, str(SCRIPT), str(store), str(alert), str(plan),
                             *map(str, receipts), str(out)], capture_output=True, timeout=5)
    if fault is None:
        assert result.returncode == 0, result.stderr
        assert out.read_bytes() == path.read_bytes()
        again = subprocess.run([sys.executable, str(SCRIPT), str(store), str(alert), str(plan),
                                *map(str, receipts), str(out)], capture_output=True, timeout=5)
        assert again.returncode == 3 and out.read_bytes() == path.read_bytes()
    else:
        assert result.returncode == 3 and not result.stdout and not out.exists()
