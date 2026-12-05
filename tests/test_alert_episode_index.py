"""Actual HTTP/restart with a deliberate native planner double."""
import copy
import http.client
import json
from pathlib import Path
import sys
import threading
from contextlib import contextmanager

import pytest

DEMO = Path(__file__).resolve().parents[1] / 'demo/go-observe'
sys.path.insert(0, str(DEMO))
import alert_webhook
sys.path.remove(str(DEMO))


@pytest.mark.parametrize('mode', ['variants', 'restart', 'new-episode', 'missing', 'corrupt', 'wrong-scope', 'before-index', 'after-index'])
def test_index(tmp_path, monkeypatch, mode):
    monkeypatch.syspath_prepend(str(DEMO))
    spool, journal, index = (tmp_path / name for name in ('spool', 'journal', 'index'))
    for root in (spool, journal, index):
        root.mkdir(mode=0o700)
    target = {'cluster': 'lab', 'namespace': 'demo', 'deployment': 'checkout'}
    firing = {'status': 'firing', 'groupKey': 'g1', 'truncatedAlerts': 0, 'commonLabels': target,
              'alerts': [{'status': 'firing', 'fingerprint': 'a'*16, 'labels': target,
                          'startsAt': '2026-01-01T00:00:00.000000001Z'}]}
    variant = {**firing, 'commonAnnotations': {'summary': 'changed'}}
    resolved = copy.deepcopy(firing)
    resolved['status'] = resolved['alerts'][0]['status'] = 'resolved'
    resolved['alerts'][0]['endsAt'] = '2026-01-01T00:01:00Z'
    native = tmp_path / 'native'
    native.write_text(f'#!{sys.executable}\n' + '''import pathlib, sys
assert sys.argv[1] == 'plan-alert'
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
if args['--out'] == '-': print('canonical plan')
else: pathlib.Path(args['--out']).write_bytes(b'canonical plan\\n')
''')
    native.chmod(0o700)

    @contextmanager
    def listening():
        with alert_webhook.make_server(0, spool, native, 'token', *target.values(),
                                       resolution=(None, journal), episode_index=index) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            def post(obj):
                conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=10)
                try:
                    conn.request('POST', '/alerts', json.dumps(obj).encode(), {'Authorization': 'Bearer token', 'Content-Type': 'application/json'})
                    response = conn.getresponse()
                    return response.status, json.loads(response.read())
                finally:
                    conn.close()
            try:
                yield post
            finally:
                server.shutdown()
                thread.join(5)

    with listening() as post:
        if mode == 'missing':
            assert post(resolved)[0] == 503
            assert not list(journal.iterdir())
            return
        if mode in ('before-index', 'after-index'):
            from alert_episode_index import publish_once
            import alert_episode_index

            def interrupted(root, path, raw):
                if path.name.startswith('episode-'):
                    if mode == 'after-index':
                        publish_once(root, path, raw)
                    raise OSError('injected index publication interruption')
                publish_once(root, path, raw)

            with monkeypatch.context() as injected:
                injected.setattr(alert_episode_index, 'publish_once', interrupted)
                assert post(firing)[0] == 503
            (original,) = spool.iterdir()
            original_bytes = (original / 'alert.json').read_bytes()
            assert json.loads(original_bytes) == firing
            assert not list(journal.iterdir())
            markers = list(index.glob('episode-*.json'))
            assert len(markers) == (1 if mode == 'after-index' else 0)
            if mode == 'before-index':
                assert post(resolved)[0] == 503
                assert not list(journal.iterdir())
            status, first = post(firing)
            assert status == 200 and first['delivery_sha256'] == original.name.removeprefix('delivery-')
            assert (original / 'alert.json').read_bytes() == original_bytes
        else:
            status, first = post(firing)
            assert status == 202
        status, second = post(variant)
        assert status == 202 and second['delivery_sha256'] != first['delivery_sha256']
        assert second['episode_sha256'] == first['episode_sha256']
        assert first['representative_delivery_sha256'] == second['representative_delivery_sha256'] == first['delivery_sha256']
        if mode == 'new-episode':
            new = copy.deepcopy(firing)
            new['alerts'][0]['startsAt'] = '2026-01-01T00:02:00Z'
            status, latest = post(new)
            assert status == 202 and latest['episode_sha256'] != first['episode_sha256']
        if mode == 'corrupt':
            (spool / ('delivery-' + first['delivery_sha256']) / 'plan.json').write_bytes(b'corrupt')
        if mode == 'wrong-scope':
            with pytest.raises(ValueError):
                alert_webhook.make_server(0, spool, native, 'token', 'lab', 'other', 'checkout',
                                          resolution=(None, journal), episode_index=index)
        if mode != 'restart':
            status, receipt = post(resolved)
            if mode == 'corrupt':
                assert status == 503 and not list(journal.iterdir())
                return
            assert status == 202 and receipt['matched_delivery_sha256'] == first['delivery_sha256']
            assert receipt['episode_sha256'] == first['episode_sha256']
    with listening() as post:
        status, receipt = post(resolved)
        assert status == (202 if mode == 'restart' else 200)
        assert receipt['matched_delivery_sha256'] == first['delivery_sha256']
        assert receipt['episode_sha256'] == first['episode_sha256']
        assert receipt['recovery_verified'] is receipt['execution_authorized'] is False
        (entry,) = journal.iterdir()
        assert json.loads((entry / 'firing.json').read_bytes()) == firing
        assert len(list(spool.iterdir())) == (3 if mode == 'new-episode' else 2)
