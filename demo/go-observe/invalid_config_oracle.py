#!/usr/bin/env python3
"""Controlled config-error evidence contract; not authenticated execution.

Three independent Pods use three immutable, non-secret ConfigMaps. The app
source is injected as an exact inline command (no separate code mount). The
operator supplies independent snapshots, witness probes and bounded logs.
A matching receipt does not establish Kubernetes collection provenance.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

NS = 'sre-invalid-config-lab'
PHASES = ('before', 'during', 'after')
KEYS = {'config_before', 'config_after', 'pod_observer', 'pod_before', 'pod_after',
        'events_observer', 'events_admin', 'probe', 'log'}
REPORTS = {'pod_report', 'event_report'}
MAX_RAW = 2 << 20


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False)


def decode(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), 'duplicate JSON key')
        return obj
    def reject(_):
        raise ValueError('invalid JSON constant')
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=reject)
    canonical(obj).encode('utf-8')
    return obj


def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_RAW, 'invalid evidence file')
        raw = stream.read(MAX_RAW + 1)
        after = os.fstat(stream.fileno())
    require(len(raw) == before.st_size and (before.st_mtime_ns, before.st_ctime_ns, before.st_size) ==
            (after.st_mtime_ns, after.st_ctime_ns, after.st_size), 'evidence changed during read')
    return raw


def version(meta):
    rv = meta['resourceVersion']
    require(type(rv) is str and rv not in ('', '0') and len(rv.encode()) <= 256, 'invalid resourceVersion')
    return rv


def identity(obj, kind, name):
    meta = obj['metadata']
    require(obj['kind'] == kind and obj['apiVersion'] == 'v1' and
            meta['namespace'] == NS and meta['name'] == name and not meta.get('deletionTimestamp'), 'wrong resource identity')
    uid = meta['uid']
    require(type(uid) is str and 0 < len(uid) <= 128, 'invalid resource UID')
    return uid, version(meta)


def events(rows, admin, name, uid):
    require(canonical(rows) == canonical(admin), 'independent EventList differs')
    meta = rows['metadata']
    require(rows['kind'] == 'EventList' and rows['apiVersion'] == 'v1' and
            meta.get('continue', '') == '' and type(meta.get('remainingItemCount', 0)) is int and
            meta.get('remainingItemCount', 0) == 0 and type(rows['items']) is list and
            len(rows['items']) <= 128, 'invalid EventList')
    version(meta)
    seen, backoffs = set(), []
    for event in rows['items']:
        ref, em = event['involvedObject'], event['metadata']
        eid = em['uid']
        require(type(eid) is str and bool(eid) and eid not in seen and em['namespace'] == NS and
                (ref['apiVersion'], ref['kind'], ref['namespace'], ref['name'], ref['uid']) ==
                ('v1', 'Pod', NS, name, uid), 'Event identity mismatch')
        seen.add(eid)
        reporters = {v for v in (event.get('source', {}).get('component'), event.get('reportingComponent')) if v}
        if (event.get('reason') == 'BackOff' and event.get('type') == 'Warning' and reporters == {'kubelet'} and
                ref.get('fieldPath') == 'spec.containers{app}' and isinstance(event.get('message'), str) and
                event['message'].startswith('Back-off restarting failed container')):
            count = event['series']['count'] if event.get('series') is not None else event.get('count', 1)
            require(type(count) is int and 0 < count <= 2**31-1, 'invalid BackOff count')
            backoffs.append(eid)
    return sorted(backoffs)


def running(status):
    return status['ready'] is True and set(status['state']) == {'running'} and type(status['state']['running']) is dict


def phase(row, stage, app_source):
    require(set(row) == KEYS, 'unexpected phase fields')
    name, bad = 'config-' + stage, stage == 'during'
    cm, pod = row['config_before'], row['pod_observer']
    cm_uid, cm_rv = identity(cm, 'ConfigMap', name)
    uid, rv = identity(pod, 'Pod', name)
    require(canonical(cm) == canonical(row['config_after']) and cm['immutable'] is True and
            not cm.get('binaryData') and set(cm['data']) == {'config.json'}, 'config snapshot or contract mismatch')
    config = cm['data']['config.json']
    require(config == ('{"log_level":"INVALID"}' if bad else '{"log_level":"INFO"}'), 'unexpected lab config value')
    config_sha = digest(config.encode())
    require(all(canonical(row[k]) == canonical(pod) for k in ('pod_before', 'pod_after')), 'independent Pod changed')
    require(not pod['metadata'].get('ownerReferences'), 'expected standalone lab Pod')
    spec, status = pod['spec'], pod['status']
    require(spec['restartPolicy'] == 'Always' and spec['automountServiceAccountToken'] is False and
            not spec.get('initContainers') and not spec.get('ephemeralContainers') and not spec.get('hostNetwork') and
            status['phase'] == 'Running', 'unexpected workload spec or status')
    volume, = spec['volumes']
    require(set(volume) == {'name','configMap'} and volume['name'] == 'config' and
            volume['configMap']['name'] == name and not volume['configMap'].get('optional') and
            set(volume['configMap']) <= {'name','defaultMode','optional'}, 'wrong ConfigMap volume')
    containers = spec['containers']
    require([c['name'] for c in containers] == ['app','witness'], 'unexpected workload containers')
    for c in containers:
        require(c['image'] == 'python:3.12-slim' and not c.get('env') and not c.get('envFrom') and
                not c.get('args') and c['volumeMounts'] == [{'name':'config','mountPath':'/config','readOnly':True}],
                'unexpected container or mount')
    require(containers[0]['command'] == ['python','-c',app_source,'--config','/config/config.json','--bind','0.0.0.0'] and
            containers[1]['command'] == ['sleep','3600'], 'unexpected lab command')
    entries = status['containerStatuses']
    require(type(entries) is list and len(entries) == 2 and {c['name'] for c in entries} == {'app','witness'}, 'missing container status')
    app, witness = ({c['name']:c for c in entries}[key] for key in ('app','witness'))
    require(running(witness) and type(witness['restartCount']) is int and witness['restartCount'] == 0, 'witness restarted')
    require(all(type(c['imageID']) is str and bool(c['imageID']) for c in (app,witness)), 'missing image identity')
    witness_id = witness['containerID']
    require(type(witness_id) is str and bool(witness_id), 'missing witness container identity')
    backoffs = events(row['events_observer'], row['events_admin'], name, uid)
    restarts = app['restartCount']
    require(type(restarts) is int and 0 <= restarts <= 2**31-1, 'invalid restart count')
    if bad:
        last = app['lastState']['terminated']
        require(set(app['state']) == {'waiting'} and app['state']['waiting']['reason'] == 'CrashLoopBackOff' and
                app['ready'] is False and restarts > 0 and type(last['exitCode']) is int and last['exitCode'] == 78 and
                last['reason'] == 'Error' and bool(backoffs), 'missing config failure or BackOff')
        container_id = last['containerID']
    else:
        require(running(app) and restarts == 0 and not backoffs, 'healthy control failed')
        container_id = app['containerID']
    require(type(container_id) is str and bool(container_id), 'missing app identity')
    expected_probe = {'pod_uid':uid,'witness_container_id':witness_id,'mounted_config_sha256':config_sha,
                      'http_status':0 if bad else 200,'outcome':'connection_refused' if bad else 'http_response',
                      'body':'' if bad else 'sre-config-ok\n'}
    expected_log = {'pod_uid':uid,'container':'app','container_id':container_id,'previous':bad,
                    'message':'SRE_CONFIG_INVALID\n' if bad else 'READY 8080\n'}
    require(canonical(row['probe']) == canonical(expected_probe) and canonical(row['log']) == canonical(expected_log),
            'probe or config error log does not match expected identity')
    normalized = copy.deepcopy(spec)
    normalized['volumes'][0]['configMap']['name'] = '<phase-config>'
    return {'pod_uid':uid,'pod_resource_version':rv,'config_uid':cm_uid,'config_resource_version':cm_rv,
            'config_sha256':config_sha,'app_container_id':container_id,'witness_container_id':witness_id,
            'restart_count':restarts,'backoff_event_uids':backoffs,'spec_sha256':digest(canonical(normalized).encode()),
            'image_ids':[app['imageID'],witness['imageID']]}


def verify(data):
    try:
        require(set(data) == set(PHASES), 'missing or extra phase')
        app_source = Path(__file__).with_name('invalid_app_config.py').read_text(encoding='utf-8')
        rows = {name:phase(data[name], name, app_source) for name in PHASES}
        for key in ('pod_uid','config_uid','app_container_id','witness_container_id'):
            require(len({row[key] for row in rows.values()}) == 3, 'phase identity reused')
        require(len({row['spec_sha256'] for row in rows.values()}) == 1 and
                len({tuple(row['image_ids']) for row in rows.values()}) == 1, 'workload or image changed')
        return {'schema_version':'sre.invalid-config-witness/v1','verdict':'MATCHED_CONTROLLED_INVALID_CONFIG_WITNESS',
                'scope':'independent_replacement_pod_snapshot_consistency','app_source_sha256':digest(app_source.encode()),
                'phases':rows,'source_authenticated':False,'live_execution_authenticated':False,
                'production_eligible':False,'execution_authorized':False,'production_causality_verified':False,
                'recovery_verified':False}
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise ValueError('malformed config evidence') from exc


def snapshot(root):
    require(not root.is_symlink() and {p.name for p in root.iterdir()} in (set(PHASES),set(PHASES)|{'receipt.json'}), 'wrong inventory')
    result = {}
    for name in PHASES:
        directory = root / name
        files = {k+'.json' for k in KEYS|REPORTS}
        require(not directory.is_symlink() and {p.name for p in directory.iterdir()} == files, 'wrong phase inventory')
        result[name] = {key:read(directory/(key+'.json')) for key in KEYS|REPORTS}
    return result


def run(args, raw):
    result = subprocess.run(args, input=raw, capture_output=True, timeout=15)
    require(result.returncode == 0 and 0 < len(result.stdout) <= MAX_RAW, 'native report replay rejected')
    return result.stdout


def replay_reports(native, name, uid, row, runner=run):
    target = ['--namespace', NS, '--pod', 'config-'+name, '--uid', uid]
    pod, events = row['pod_observer'], row['events_observer']
    return {'pod_report': runner([native, 'replay-pod', *target, '--sha256', digest(pod)], pod),
            'event_report': runner([native, 'replay-events', *target, '--sha256', digest(events)], events)}


def review(root, native):
    frozen = snapshot(root)
    receipt = verify({name:{key:decode(raw) for key,raw in row.items() if key in KEYS} for name,row in frozen.items()})
    for name,row in frozen.items():
        uid = receipt['phases'][name]['pod_uid']
        reports = replay_reports(native, name, uid, row)
        require(all(reports[key] == row[key] for key in REPORTS), 'native report replay rejected')
    require(snapshot(root) == frozen, 'evidence changed during native replay')
    receipt.update(native_reports_replayed=True,source_sha256={name:{key:digest(raw) for key,raw in row.items()} for name,row in frozen.items()})
    existing = root/'receipt.json'
    if existing.exists() or existing.is_symlink():
        require(canonical(decode(read(existing))) == canonical(receipt), 'receipt mismatch')
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory',type=Path,required=True)
    parser.add_argument('--native',required=True)
    args = parser.parse_args()
    try:
        print(canonical(review(args.directory,args.native)))
        return 0
    except (ValueError,OSError,KeyError,TypeError,AttributeError,RecursionError,subprocess.SubprocessError):
        print('UNKNOWN: invalid config evidence rejected',file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main())
