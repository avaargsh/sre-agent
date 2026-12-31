"""Offline wrong-port Event corroboration; not source or execution authentication."""
import hashlib
import ipaddress
import json
import os
import stat
import sys

from wrong_port_witness import require, verify

MAX_RAW = 2 << 20


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False)


def event_facts(pod, observed, admin):
    try:
        require(canonical(observed) == canonical(admin), 'admin EventList differs')
        meta = observed['metadata']
        rv = meta['resourceVersion']
        require(observed['apiVersion'] == 'v1' and observed['kind'] == 'EventList' and
                type(rv) is str and 0 < len(rv) <= 256 and rv != '0' and
                meta.get('continue', '') == '' and type(meta.get('remainingItemCount', 0)) is int and
                meta.get('remainingItemCount', 0) == 0, 'invalid or incomplete EventList')
        name, uid = pod['metadata']['name'], pod['metadata']['uid']
        ip = str(ipaddress.IPv4Address(pod['status']['podIP']))
        address = f'{ip}:18081'
        message = f'Readiness probe failed: Get "http://{address}/healthz": dial tcp {address}: connect: connection refused'
        items = observed['items']
        require(type(items) is list and len(items) <= 128, 'invalid Event membership')
        seen, matched = set(), []
        for row in items:
            em, ref = row['metadata'], row['involvedObject']
            event_uid = em['uid']
            require(type(event_uid) is str and bool(event_uid) and event_uid not in seen and
                    em['namespace'] == 'golden-demo' and
                    (ref['apiVersion'], ref['kind'], ref['namespace'], ref['name'], ref['uid']) ==
                    ('v1', 'Pod', 'golden-demo', name, uid), 'wrong Event identity')
            seen.add(event_uid)
            reporters = {v for v in (row.get('source', {}).get('component'), row.get('reportingComponent')) if v}
            if (reporters == {'kubelet'} and row.get('type') == 'Warning' and row.get('reason') == 'Unhealthy' and
                    ref.get('fieldPath') == 'spec.containers{checkout}' and row.get('message') == message):
                series = row.get('series')
                count = series['count'] if series is not None else row.get('count', 1)
                require(type(count) is int and 0 < count <= 2**31 - 1, 'invalid Event count')
                matched.append(event_uid)
        require(bool(matched), 'no exact wrong-port readiness warning')
        return dict(event_uids=sorted(matched), event_resource_version=rv,
                    event_freshness_verified=False, root_cause_verified=False, recovery_verified=False)
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise ValueError('malformed Event evidence') from exc


def review(data, observed, admin):
    return dict(verify(data), **event_facts(data['during']['pod'], observed, admin))


def read_bytes(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), 'not a regular evidence file')
        raw = stream.read(MAX_RAW + 1)
    require(0 < len(raw) <= MAX_RAW, 'invalid evidence size')
    return raw


def decode(raw):
    require(0 < len(raw) <= MAX_RAW, 'invalid evidence size')
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), 'duplicate JSON key')
        return obj
    def invalid(_):
        raise ValueError('nonfinite JSON')
    obj = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
    canonical(obj)
    return obj


def read(path):
    raw = read_bytes(path)
    return decode(raw), hashlib.sha256(raw).hexdigest()


def main(args):
    if len(args) != 3:
        return 2
    try:
        sources = [read(path) for path in args]
        result = review(*(row[0] for row in sources))
        result['source_sha256'] = dict(zip(('parent', 'observer_events', 'admin_events'), (row[1] for row in sources)))
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, OSError, RecursionError):
        print('UNKNOWN: wrong-port Event evidence rejected', file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
