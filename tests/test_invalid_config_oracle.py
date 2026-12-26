import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'demo/go-observe/invalid_config_oracle.py'
SPEC = importlib.util.spec_from_file_location('invalid_config_oracle', SCRIPT)
oracle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(oracle)
NS = 'sre-invalid-config-lab'
APP = (SCRIPT.parent / 'invalid_app_config.py').read_text()


def encode(obj):
    return (json.dumps(obj, sort_keys=True) + '\n').encode()


def phase(name):
    bad = name == 'during'
    uid = name + '-pod-uid'
    cfg = '{"log_level":"INVALID"}' if bad else '{"log_level":"INFO"}'
    cm = {'apiVersion':'v1','kind':'ConfigMap','metadata':{'namespace':NS,'name':'config-'+name,'uid':name+'-cm-uid','resourceVersion':'10-'+name},'immutable':True,'data':{'config.json':cfg}}
    mount = {'name':'config','mountPath':'/config','readOnly':True}
    running = {'running':{'startedAt':'2026-01-01T00:00:00Z'}}
    app = {'name':'app','ready':not bad,'restartCount':2 if bad else 0,'containerID':'containerd://app-'+name,'imageID':'python@sha256:fixture','state':{'waiting':{'reason':'CrashLoopBackOff'}} if bad else running,'lastState':{'terminated':{'exitCode':78,'reason':'Error','containerID':'containerd://exit-'+name}} if bad else {}}
    witness = {'name':'witness','ready':True,'restartCount':0,'containerID':'containerd://witness-'+name,'imageID':'python@sha256:fixture','state':running,'lastState':{}}
    pod = {'apiVersion':'v1','kind':'Pod','metadata':{'namespace':NS,'name':'config-'+name,'uid':uid,'resourceVersion':'20-'+name},'spec':{'restartPolicy':'Always','automountServiceAccountToken':False,'containers':[{'name':'app','image':'python:3.12-slim','command':['python','-c',APP,'--config','/config/config.json','--bind','0.0.0.0'],'volumeMounts':[mount]},{'name':'witness','image':'python:3.12-slim','command':['sleep','3600'],'volumeMounts':[mount]}],'volumes':[{'name':'config','configMap':{'name':'config-'+name}}]},'status':{'phase':'Running','containerStatuses':[app,witness]}}
    event = {'apiVersion':'v1','kind':'EventList','metadata':{'resourceVersion':'30-'+name},'items':[]}
    if bad:
        event['items']=[{'metadata':{'namespace':NS,'uid':'backoff-event'},'involvedObject':{'apiVersion':'v1','kind':'Pod','namespace':NS,'name':'config-'+name,'uid':uid,'fieldPath':'spec.containers{app}'},'source':{'component':'kubelet'},'type':'Warning','reason':'BackOff','message':'Back-off restarting failed container app','count':2}]
    probe = {'pod_uid':uid,'witness_container_id':witness['containerID'],'mounted_config_sha256':hashlib.sha256(cfg.encode()).hexdigest(),'http_status':0 if bad else 200,'outcome':'connection_refused' if bad else 'http_response','body':'' if bad else 'sre-config-ok\n'}
    log = {'pod_uid':uid,'container':'app','container_id':app['lastState']['terminated']['containerID'] if bad else app['containerID'],'previous':bad,'message':'SRE_CONFIG_INVALID\n' if bad else 'READY 8080\n'}
    return {'config_before':cm,'config_after':copy.deepcopy(cm),'pod_observer':pod,'pod_before':copy.deepcopy(pod),'pod_after':copy.deepcopy(pod),'events_observer':event,'events_admin':copy.deepcopy(event),'probe':probe,'log':log}


def bundle():
    return {name:phase(name) for name in ('before','during','after')}


def test_config_error_witness():
    result=oracle.verify(bundle())
    assert result['verdict']=='MATCHED_CONTROLLED_INVALID_CONFIG_WITNESS'
    assert result['source_authenticated'] is False
    assert result['production_eligible'] is False
    assert len(result['phases'])==3


@pytest.mark.parametrize('fault',['mutable_config','extra_config_key','wrong_config','changed_config_rv','wrong_mount','wrong_mounted_digest','wrong_log','wrong_log_container','wrong_exit','not_waiting','wrong_event','event_admin_disagrees','wrong_event_uid','wrong_probe','bad_recovery','reused_pod_uid','changed_image','changed_pod_rv','duplicate_config_uid','witness_restart','wrong_namespace','secret_mount'])
def test_reject_mismatch(fault):
    data=bundle(); d=data['during']; pod=d['pod_observer']; cm=d['config_before']
    if fault=='mutable_config': cm['immutable']=False
    elif fault=='extra_config_key': cm['data']['secret']='never-display'
    elif fault=='wrong_config': cm['data']['config.json']='{"log_level":"INFO"}'
    elif fault=='changed_config_rv': d['config_after']['metadata']['resourceVersion']='changed'
    elif fault=='wrong_mount': pod['spec']['volumes'][0]['configMap']['name']='other'
    elif fault=='wrong_mounted_digest': d['probe']['mounted_config_sha256']='0'*64
    elif fault=='wrong_log': d['log']['message']='unrelated crash\n'
    elif fault=='wrong_log_container': d['log']['container_id']='wrong'
    elif fault=='wrong_exit': pod['status']['containerStatuses'][0]['lastState']['terminated']['exitCode']=1
    elif fault=='not_waiting': pod['status']['containerStatuses'][0]['state']={'running':{}}
    elif fault=='wrong_event': d['events_observer']['items'][0]['reason']='Unhealthy'
    elif fault=='event_admin_disagrees': d['events_admin']['metadata']['resourceVersion']='changed'
    elif fault=='wrong_event_uid': d['events_observer']['items'][0]['involvedObject']['uid']='other'
    elif fault=='wrong_probe': d['probe']['outcome']='exec_error'
    elif fault=='bad_recovery': data['after']['probe']['http_status']=503
    elif fault=='reused_pod_uid': data['after']['pod_observer']['metadata']['uid']='before-pod-uid'; data['after']['pod_before']=copy.deepcopy(data['after']['pod_observer']); data['after']['pod_after']=copy.deepcopy(data['after']['pod_observer']); data['after']['probe']['pod_uid']='before-pod-uid'; data['after']['log']['pod_uid']='before-pod-uid'
    elif fault=='changed_image': pod['spec']['containers'][0]['image']='other'
    elif fault=='changed_pod_rv': d['pod_after']['metadata']['resourceVersion']='changed'
    elif fault=='duplicate_config_uid': cm['metadata']['uid']='before-cm-uid'
    elif fault=='witness_restart': pod['status']['containerStatuses'][1]['restartCount']=1
    elif fault=='wrong_namespace': cm['metadata']['namespace']='default'
    elif fault=='secret_mount': pod['spec']['volumes'].append({'name':'secret','secret':{'secretName':'private'}})
    if fault!='changed_config_rv': d['config_after']=copy.deepcopy(cm)
    if fault!='changed_pod_rv': d['pod_before']=copy.deepcopy(pod); d['pod_after']=copy.deepcopy(pod)
    if fault!='event_admin_disagrees': d['events_admin']=copy.deepcopy(d['events_observer'])
    with pytest.raises(ValueError): oracle.verify(data)


def test_native_reports_replay(tmp_path):
    native=os.environ.get('SRE_CONFIG_TEST_NATIVE')
    if not native: pytest.skip('set native CLI')
    data=bundle()
    for name,row in data.items():
        folder=tmp_path/name; folder.mkdir()
        for key,value in row.items(): (folder/(key+'.json')).write_bytes(encode(value))
        pod=row['pod_observer']; uid=pod['metadata']['uid']
        for key,command,report in [('pod_observer','replay-pod','pod_report'),('events_observer','replay-events','event_report')]:
            raw=(folder/(key+'.json')).read_bytes()
            run=subprocess.run([native,command,'--namespace',NS,'--pod','config-'+name,'--uid',uid,'--sha256',hashlib.sha256(raw).hexdigest()],input=raw,capture_output=True,check=True)
            (folder/(report+'.json')).write_bytes(run.stdout)
    receipt=oracle.review(tmp_path,native)
    assert receipt['native_reports_replayed'] is True
    assert receipt['live_execution_authenticated'] is False
    (tmp_path/'receipt.json').write_bytes(encode(receipt))
    assert oracle.review(tmp_path,native)==receipt
    (tmp_path/'during/pod_report.json').write_text('{}')
    with pytest.raises(ValueError): oracle.review(tmp_path,native)
