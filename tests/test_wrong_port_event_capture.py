import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from test_wrong_port_event import evidence
from wrong_port_event_capture import capture, replay


def raw(obj):
    return json.dumps(obj, sort_keys=True).encode()


def runner_for(event, admin, *, reject_replay=False):
    calls = []
    def run(args, data=None):
        calls.append((args, data))
        if args[1] == 'capture-events':
            return raw(event)
        if args[1] == 'replay-events':
            assert data == raw(event)
            if reject_replay:
                raise ValueError('native replay rejected')
            return b'{"test_native_report":true}\n'
        assert args[1:3] == ['--kubeconfig', '/admin']
        query = parse_qs(urlsplit(args[-1]).query)
        assert query == {'fieldSelector': ['involvedObject.uid=during-pod'], 'limit': ['128'], 'resourceVersion': ['42'], 'resourceVersionMatch': ['Exact']}
        return raw(admin)
    return run, calls


def test_capture_and_replay(tmp_path):
    data, event, admin = evidence()
    runner, calls = runner_for(event, admin)
    out = tmp_path / 'events'
    capture(data['during'], out, '/native', 'https://127.0.0.1:6443', '/ca', '/token', '/admin', runner)
    assert len(calls) == 3
    assert {p.name for p in out.iterdir()} == {'observer.json', 'admin.json', 'native-report.json'}
    result = replay(data, out, '/native', runner)
    assert result['event_uids'] == ['event-1']
    assert result['native_report_replayed'] is True
    assert result['live_execution_authenticated'] is False
    with pytest.raises((ValueError, OSError)):
        capture(data['during'], out, '/native', 'https://127.0.0.1:6443', '/ca', '/token', '/admin', runner)


@pytest.mark.parametrize('bad', ['http', 'admin', 'native'])
def test_capture_rejects_without_output(tmp_path, bad):
    data, event, admin = evidence()
    if bad == 'admin': admin['metadata']['resourceVersion'] = '43'
    runner, _ = runner_for(event, admin, reject_replay=bad == 'native')
    out = tmp_path / 'events'
    with pytest.raises(ValueError):
        capture(data['during'], out, '/native', 'http://localhost' if bad == 'http' else 'https://127.0.0.1:6443', '/ca', '/token', '/admin', runner)
    assert not out.exists()


def test_replay_rejects_changed_report(tmp_path):
    data, event, admin = evidence()
    runner, _ = runner_for(event, admin)
    out = tmp_path / 'events'
    capture(data['during'], out, '/native', 'https://127.0.0.1:6443', '/ca', '/token', '/admin', runner)
    (out / 'native-report.json').write_text('{}')
    with pytest.raises(ValueError):
        replay(data, out, '/native', runner)
