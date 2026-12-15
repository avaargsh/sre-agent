"""Collect controlled config-error phases for the existing offline Oracle.

Use only the dedicated Kind launcher. Admin reads/logs/exec are separate from
native read-only Pod and Event proxy endpoints; no credentials enter evidence.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode, urlsplit

from invalid_config_oracle import KEYS, REPORTS, NS, PHASES, MAX_RAW, canonical, decode, digest, identity, phase, require, version

APP = Path(__file__).with_name('invalid_app_config.py')
# The completed witness process distinguishes a refused socket from an exec,
# timeout, unexpected response, or configuration file error. Only fixed lab
# values/digests leave this process; do not emit the config body.
PROBE = '''import hashlib, http.client, json
from pathlib import Path
raw = Path('/config/config.json').read_bytes()
assert len(raw) <= 4096
result = {'mounted_config_sha256': hashlib.sha256(raw).hexdigest()}
conn = http.client.HTTPConnection('127.0.0.1', 8080, timeout=2)
try:
    conn.request('GET', '/healthz')
    response = conn.getresponse()
    body = response.read(128)
    assert response.status == 200 and body == b'sre-config-ok\\n'
    result.update(http_status=200, outcome='http_response', body=body.decode('ascii'))
except ConnectionRefusedError:
    result.update(http_status=0, outcome='connection_refused', body='')
finally:
    conn.close()
print(json.dumps(result, sort_keys=True))
'''


def fixture(stage):
    require(stage in PHASES, 'unknown phase')
    name = 'config-' + stage
    def metadata():
        return {'namespace':NS, 'name':name}
    cm = {'apiVersion':'v1','kind':'ConfigMap','metadata':metadata(),'immutable':True,
          'data':{'config.json':'{"log_level":"INVALID"}' if stage == 'during' else '{"log_level":"INFO"}'}}
    def container(name, cmd):
        return {'name':name, 'image':'python:3.12-slim', 'command':cmd,
                'volumeMounts':[{'name':'config','mountPath':'/config','readOnly':True}],
                'resources':{'requests':{'cpu':'10m','memory':'16Mi'},'limits':{'memory':'128Mi'}}}
    app = container('app',['python','-c',APP.read_text(encoding='utf-8'),'--config','/config/config.json','--bind','0.0.0.0'])
    app['readinessProbe'] = {'httpGet':{'path':'/healthz','port':8080},'periodSeconds':2}
    pod = {'apiVersion':'v1','kind':'Pod','metadata':metadata(),'spec':{
        'restartPolicy':'Always','automountServiceAccountToken':False,'enableServiceLinks':False,
        'containers':[app,container('witness',['sleep','3600'])],
        'volumes':[{'name':'config','configMap':{'name':name}}]}}
    return {'apiVersion':'v1','kind':'List','items':[cm,pod]}


def run(args, raw=None):
    proc = subprocess.run(args,input=raw,capture_output=True,timeout=25)
    require(proc.returncode == 0 and 0 < len(proc.stdout) <= MAX_RAW, 'command rejected')
    return proc.stdout


def local_proxy(url):
    obj = urlsplit(url)
    require(obj.scheme=='http' and obj.hostname=='127.0.0.1' and obj.port in (18086,18087) and
            not obj.username and not obj.password and not obj.path and not obj.query and not obj.fragment,
            'dedicated loopback proxy required')


def capture_once(folder, stage, native, admin, pod_proxy, event_proxy, runner=run):
    require(stage in PHASES and not os.path.lexists(folder), 'invalid or existing phase')
    local_proxy(pod_proxy)
    local_proxy(event_proxy)
    require(pod_proxy != event_proxy,'separate reader proxies required')
    name = 'config-' + stage
    bad = stage == 'during'
    base = '/api/v1/namespaces/' + NS
    k = ['kubectl','--kubeconfig',admin,'--request-timeout=15s']
    def get(path):
        return runner(k+['get','--raw',path])
    raw = {}
    raw['config_before'] = get(base+'/configmaps/'+name)
    raw['pod_before'] = get(base+'/pods/'+name)
    pod = decode(raw['pod_before'])
    uid,_ = identity(pod,'Pod',name)
    target = ['--namespace',NS,'--pod',name,'--uid',uid]
    raw['pod_observer'] = runner([native,'capture-pod','--kube-api',pod_proxy,*target])
    # Derive identities from the captured snapshot, never from log or exec text.
    statuses = {c['name']:c for c in pod['status']['containerStatuses']}
    app,witness = statuses['app'],statuses['witness']
    probe = decode(runner(k+['-n',NS,'exec',name,'-c','witness','--','python','-c',PROBE]))
    require(set(probe)=={'mounted_config_sha256','http_status','outcome','body'},'unexpected probe fields')
    probe.update(pod_uid=uid,witness_container_id=witness['containerID'])
    raw['probe'] = canonical(probe).encode()
    log = runner(k+['-n',NS,'logs',name,'-c','app','--limit-bytes=256']+(['--previous'] if bad else []))
    require(log == (b'SRE_CONFIG_INVALID\n' if bad else b'READY 8080\n'), 'unexpected app log')
    raw['log'] = canonical({'pod_uid':uid,'container':'app','container_id':app['lastState']['terminated']['containerID'] if bad else app['containerID'],
                            'previous':bad,'message':log.decode('ascii')}).encode()
    raw['events_observer'] = runner([native,'capture-events','--kube-api',event_proxy,*target])
    rv = version(decode(raw['events_observer'])['metadata'])
    query = urlencode({'fieldSelector':'involvedObject.uid='+uid,'limit':128,'resourceVersion':rv,'resourceVersionMatch':'Exact'})
    raw['events_admin'] = get(base+'/events?'+query)
    raw['pod_after'] = get(base+'/pods/'+name)
    raw['config_after'] = get(base+'/configmaps/'+name)
    phase({key:decode(value) for key,value in raw.items()},stage,APP.read_text(encoding='utf-8'))
    for key,command,report in [('pod_observer','replay-pod','pod_report'),('events_observer','replay-events','event_report')]:
        raw[report] = runner([native,command,*target,'--sha256',digest(raw[key])],raw[key])
        require(type(decode(raw[report])) is dict,'invalid native report')
    require(set(raw)==KEYS|REPORTS,'incomplete phase')
    folder.mkdir(mode=0o700)
    try:
        for key,payload in raw.items():
            with (folder/(key+'.json')).open('xb') as stream:
                os.fchmod(stream.fileno(),0o600)
                stream.write(payload)
    except OSError:
        for key in raw:
            (folder/(key+'.json')).unlink(missing_ok=True)
        folder.rmdir()
        raise


def collect(root,stage,native,admin,pod_proxy,event_proxy):
    final = root/stage
    require(not os.path.lexists(final),'phase already exists')
    deadline = time.monotonic()+300
    while time.monotonic()<deadline:
        with tempfile.TemporaryDirectory(prefix='.config-',dir=root) as tmp:
            candidate = Path(tmp)/'phase'
            try:
                capture_once(candidate,stage,native,admin,pod_proxy,event_proxy)
            except (ValueError,KeyError,TypeError,IndexError,AttributeError,subprocess.SubprocessError):
                time.sleep(2)
                continue
            require(not os.path.lexists(final),'phase already exists')
            candidate.rename(final)
            return
    raise ValueError('phase did not converge')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('fixture','collect'))
    parser.add_argument('--phase',choices=PHASES,required=True)
    parser.add_argument('--directory',type=Path)
    for arg in ('native','admin','pod-proxy','event-proxy'):
        parser.add_argument('--'+arg)
    args=parser.parse_args()
    try:
        if args.action=='fixture':
            print(canonical(fixture(args.phase)))
        else:
            require(all((args.directory,args.native,args.admin,args.pod_proxy,args.event_proxy)),'collector config missing')
            collect(args.directory,args.phase,args.native,args.admin,args.pod_proxy,args.event_proxy)
        return 0
    except (ValueError,OSError,KeyError,TypeError,IndexError,AttributeError,RecursionError,subprocess.SubprocessError):
        print('UNKNOWN: invalid-config lab collection rejected',file=sys.stderr)
        return 3


if __name__=='__main__':
    sys.exit(main())
