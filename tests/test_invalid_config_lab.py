import copy
import hashlib
import json
from urllib.parse import parse_qs, urlsplit
from pathlib import Path
import sys

import pytest
from test_invalid_config_oracle import phase, encode, APP

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo/go-observe'))
import invalid_config_lab as lab


def test_fixture_matches_oracle_contract():
    for stage in lab.PHASES:
        cfg, pod = lab.fixture(stage)['items']
        ref = phase(stage)
        assert cfg['data'] == ref['config_before']['data']
        assert cfg['immutable'] is True
        assert pod['metadata']['namespace'] == lab.NS
        assert pod['spec']['volumes'] == ref['pod_observer']['spec']['volumes']
        assert pod['spec']['containers'][0]['command'] == ref['pod_observer']['spec']['containers'][0]['command']
        assert pod['spec']['automountServiceAccountToken'] is False


def fake_runner(stage, fault=None):
    row = phase(stage)
    calls = []
    def run(args, raw=None):
        calls.append(args)
        if args[0] == '/native':
            if args[1] == 'capture-pod': return encode(row['pod_observer'])
            if args[1] == 'capture-events': return encode(row['events_observer'])
            assert args[args.index('--sha256')+1] == hashlib.sha256(raw).hexdigest()
            return b'{"native_test_double":true}\n'
        assert args[:3] == ['kubectl','--kubeconfig','/admin']
        if 'exec' in args:
            probe = {k: v for k,v in row['probe'].items() if k not in ('pod_uid','witness_container_id')}
            if fault == 'probe': probe['outcome'] = 'timeout'
            return encode(probe)
        if 'logs' in args:
            assert ('--previous' in args) == (stage == 'during')
            return b'unknown\n' if fault == 'log' else row['log']['message'].encode()
        path = args[-1]
        if '/configmaps/' in path: return encode(row['config_before'])
        if '/events?' in path:
            query = parse_qs(urlsplit(path).query)
            assert query == {'fieldSelector':['involvedObject.uid='+row['pod_observer']['metadata']['uid']], 'resourceVersion':['30-'+stage], 'resourceVersionMatch':['Exact'], 'limit':['128']}
            event = copy.deepcopy(row['events_admin'])
            if fault == 'event': event['metadata']['resourceVersion']='wrong'
            return encode(event)
        assert '/pods/' in path
        pod = copy.deepcopy(row['pod_before'])
        if fault == 'pod' and sum('/pods/' in c[-1] for c in calls) == 2: pod['metadata']['resourceVersion']='wrong'
        return encode(pod)
    return run,calls


@pytest.mark.parametrize('stage', ['before','during','after'])
def test_collect_binds_admin_observer_and_actual_outputs(tmp_path, stage):
    runner,calls=fake_runner(stage)
    folder=tmp_path/stage
    lab.capture_once(folder,stage,'/native','/admin','http://127.0.0.1:18086','http://127.0.0.1:18087',runner)
    assert set(p.name for p in folder.iterdir()) == {k+'.json' for k in lab.KEYS|lab.REPORTS}
    assert len([c for c in calls if c[0]=='/native'])==4
    assert json.loads((folder/'log.json').read_text())==phase(stage)['log']
    assert json.loads((folder/'probe.json').read_text())==phase(stage)['probe']
    with pytest.raises((ValueError,OSError)):
        lab.capture_once(folder,stage,'/native','/admin','http://127.0.0.1:18086','http://127.0.0.1:18087',runner)


@pytest.mark.parametrize('fault',['event','pod','log','probe'])
def test_reject_without_publishing_partial_phase(tmp_path,fault):
    runner,_=fake_runner('during',fault)
    folder=tmp_path/'during'
    with pytest.raises(ValueError):
        lab.capture_once(folder,'during','/native','/admin','http://127.0.0.1:18086','http://127.0.0.1:18087',runner)
    assert not folder.exists()


def test_native_capture_and_independent_roundtrip(tmp_path):
    """Real native HTTP client + replay; synthetic API and admin-only operations."""
    import os
    from contextlib import ExitStack
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    from invalid_config_oracle import review

    native = os.environ.get('SRE_CONFIG_TEST_NATIVE')
    if not native:
        pytest.skip('set SRE_CONFIG_TEST_NATIVE to a built native CLI')
    native = str(Path(native).resolve(strict=True))
    current = {'stage': 'before', 'bad_event': False}
    requests = []
    base = '/api/v1/namespaces/' + lab.NS

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            stage = current['stage']
            row = phase(stage)
            url = urlsplit(self.path)
            requests.append((self.server.server_port, self.path))
            if self.server.server_port == 18086 and url.path == base+'/pods/config-'+stage and not url.query:
                raw = encode(row['pod_observer'])
            elif (self.server.server_port == 18087 and url.path == base+'/events' and
                  parse_qs(url.query) == {'fieldSelector': ['involvedObject.uid='+row['pod_observer']['metadata']['uid']], 'limit': ['128']}):
                event = row['events_observer']
                if current['bad_event']:
                    event['items'][0]['involvedObject']['uid'] = 'other-pod'
                raw = encode(event)
            else:
                self.send_error(400)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_):
            pass

    def capture(folder, stage):
        current['stage'] = stage
        admin, _ = fake_runner(stage)

        def runner(args, raw=None):
            if args[0] == native:
                return lab.run(args, raw)
            return admin(args, raw)

        lab.capture_once(folder, stage, native, '/admin', 'http://127.0.0.1:18086',
                         'http://127.0.0.1:18087', runner)

    def stop(server, thread):
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()

    with ExitStack() as stack:
        for port in (18086, 18087):
            server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(stop, server, thread)
        for stage in lab.PHASES:
            capture(tmp_path/stage, stage)
        assert len(requests) == 6
        receipt = review(tmp_path, native)
        assert receipt['native_reports_replayed'] is True
        assert receipt['live_execution_authenticated'] is False
        assert receipt['production_eligible'] is False
        (tmp_path/'receipt.json').write_bytes(encode(receipt))
        assert review(tmp_path, native) == receipt
        # Native capture itself rejects a foreign UID in the EventList;
        # neither a partial phase nor a valid receipt may be published.
        current['bad_event'] = True
        rejected = tmp_path.parent/(tmp_path.name+'-rejected')
        with pytest.raises(ValueError):
            capture(rejected, 'during')
        assert not rejected.exists()
        assert len(requests) == 8
