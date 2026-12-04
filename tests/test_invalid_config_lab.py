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
