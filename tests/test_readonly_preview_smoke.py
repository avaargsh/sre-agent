"""Exercise real package extraction and smoke routing with command doubles."""
import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/readonly_preview.py'
spec = importlib.util.spec_from_file_location('readonly_preview', SCRIPT)
preview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preview)


@pytest.mark.parametrize('version,fault', [('v1', None), ('v2', None), ('v3', None), ('v4', None), ('v5', None),
                                            ('v3', 'event-help'), ('v3', 'native-bundle'), ('v3', 'status-authority'),
                                            ('v4', 'event-projection'), ('v4', 'event-replay'), ('v5', 'gpu-authority'), ('v5', 'gpu-count'), ('v5', 'gpu-failure')])
def test_extracted_smoke(tmp_path, monkeypatch, version, fault):
    modes = {'v1': preview.FILES_V1, 'v2': preview.FILES_V2, 'v3': preview.FILES_V3, 'v4': preview.FILES_V4, 'v5': preview.FILES}[version]
    files = {name: ('synthetic: ' + name).encode() for name in modes}
    # Force the same manifest verification and extraction input as --smoke.
    archive = preview.make_archive('a'*40, 'b'*40, files)
    _, restored = preview.verify_archive(archive, preview.sha256(archive), 'a'*40)
    calls = []
    monkeypatch.setattr(preview.platform, 'system', lambda: 'Linux')
    monkeypatch.setattr(preview.platform, 'machine', lambda: 'x86_64')
    def command(args, cwd, *, env=None, timeout=180, input=None):
        args = [str(arg) for arg in args]
        calls.append(args)
        assert env['PIP_NO_INDEX'] == '1' and env['PYTHONNOUSERSITE'] == '1'
        root = cwd / 'package'
        for name, content in files.items():
            path = root / name
            assert path.read_bytes() == content
            assert path.stat().st_mode & 0o777 == modes[name]
        if args[1:3] in (['-m', 'venv'], ['-m', 'pip']):
            return b''
        if args[1] in ('replay-events', 'verify-events-report'):
            assert version in ('v4', 'v5') and input is not None
            assert args[args.index('--sha256') + 1] == preview.sha256(input)
            if args[1] == 'replay-events':
                return json.dumps({'events': [{'uid': 'preview-event', 'type': 'Warning', 'reason': 'Unhealthy'}],
                                   'source_authenticated': fault == 'event-projection',
                                   'raw_sha256': preview.sha256(input)}).encode()
            assert json.loads(Path(args[args.index('--report') + 1]).read_bytes())['raw_sha256'] == preview.sha256(input)
            return b'UNKNOWN\n' if fault == 'event-replay' else b'STRUCTURALLY_LINKED\n'
        if args[1] == 'verify-bundle':
            return json.dumps({'status': 'UNKNOWN' if fault == 'native-bundle' else 'STRUCTURALLY_VALID'}).encode()
        if args[-1] == '--help':
            assert Path(args[1]).is_file()
            if fault == 'event-help' and Path(args[1]).name == 'render_alert_event_report.py':
                raise ValueError('command failed: event help')
            return b''
        if args[1] == '-c':
            return json.dumps({'delivery_sha256': 'd'*64, 'admission': 'ACCEPTED', 'exact_replay': 'REUSED'}).encode()
        if Path(args[1]).name == 'alert_status.py':
            return json.dumps({'delivery_sha256': 'd'*64, 'status': 'PENDING', 'source_authenticated': False,
                               'root_cause_verified': False, 'recovery_verified': False, 'retry_authorized': False,
                               'execution_authorized': fault == 'status-authority'}).encode()
        if Path(args[1]).name == 'verify_installed_ccp_gpu.py':
            assert version == 'v5'
            if fault == 'gpu-failure':
                raise ValueError('command failed: GPU smoke')
            return json.dumps({"status": "PASS", "synthetic": True, "production_eligible": False,
                "reference_match": "REPORTED_POD_REFERENCE_MATCH", "matched_pods": 0 if fault == 'gpu-count' else 1,
                "matched_plugin_references": 1, "matched_claim_references": 1,
                "baseline_rca_unchanged": True, "negative_cases": 3,
                "missing_identity_case": "NO_REPORTED_MATCH", "source_authenticated": False,
                "execution_authorized": fault == 'gpu-authority', "physical_gpu_mapping_verified": False}).encode()
        assert Path(args[1]).name in ('verify_installed_evaluation.py', 'verify_installed_endpoint.py', 'verify_replay_endpoint_rca.py')
        return b'{"status":"PASS","production_eligible":false}'
    monkeypatch.setattr(preview, 'run', command)
    if fault:
        with pytest.raises(ValueError):
            preview.smoke(restored)
        return
    result = preview.smoke(restored)
    assert result['status'] == 'PASS' and result['production_eligible'] is False
    assert ('ccp_gpu_smoke' in result) is (version == 'v5')
    help_calls = [Path(args[1]).name for args in calls if args[-1] == '--help']
    if version in ('v4', 'v5'):
        assert result['event_smoke'] == {'status': 'STRUCTURALLY_LINKED', 'synthetic': True,
                                         'source_collection': False, 'source_authenticated': False, 'warning_count': 1}
        assert [args[1] for args in calls if args[1] in ('replay-events', 'verify-events-report')] == ['replay-events', 'verify-events-report']
    else:
        assert 'event_smoke' not in result
    if version == 'v1':
        assert not help_calls and 'alert_worker_smoke' not in result
    else:
        expected = list(preview.alert_entrypoints(version))
        assert help_calls == expected
        assert result['alert_worker_smoke'] == {'entrypoints': expected, 'admission': 'ACCEPTED',
            'exact_replay': 'REUSED', 'local_status': 'PENDING', 'source_collection': False, 'execution_authorized': False}
