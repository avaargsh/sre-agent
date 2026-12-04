import copy
import importlib.util
import sys
from pathlib import Path

import pytest
from test_wrong_port_witness import phase

DEMO = Path(__file__).resolve().parents[1] / 'demo/go-endpoint'
sys.path.insert(0, str(DEMO))
from wrong_port_event import review


def evidence():
    data = {p: phase(p, n, port) for p, n, port in [('before', 1, 8080), ('during', 2, 18081), ('after', 3, 8080)]}
    event = {'metadata': {'resourceVersion': '42'}, 'kind': 'EventList', 'apiVersion': 'v1', 'items': [{
        'metadata': {'namespace': 'golden-demo', 'uid': 'event-1'},
        'involvedObject': {'apiVersion': 'v1', 'kind': 'Pod', 'namespace': 'golden-demo', 'name': 'during-pod', 'uid': 'during-pod', 'fieldPath': 'spec.containers{checkout}'},
        'source': {'component': 'kubelet'}, 'type': 'Warning', 'reason': 'Unhealthy', 'count': 1,
        'message': 'Readiness probe failed: Get "http://10.0.0.1:18081/healthz": dial tcp 10.0.0.1:18081: connect: connection refused'}]}
    return data, event, copy.deepcopy(event)


def test_exact_event():
    data, event, admin = evidence()
    receipt = review(data, event, admin)
    assert receipt['event_uids'] == ['event-1']
    assert receipt['live_execution_authenticated'] is False


@pytest.mark.parametrize('case', ['wrong_port', 'wrong_ip', 'liveness', 'wrong_uid', 'wrong_reporter', 'wrong_container', 'pagination', 'admin_disagrees', 'missing', 'duplicate', 'wrong_count'])
def test_reject_wrong_event(case):
    data, event, admin = evidence()
    row = event['items'][0]
    if case == 'wrong_port': row['message'] = row['message'].replace('18081', '8080')
    elif case == 'wrong_ip': row['message'] = row['message'].replace('10.0.0.1', '10.0.0.2')
    elif case == 'liveness': row['message'] = row['message'].replace('Readiness', 'Liveness')
    elif case == 'wrong_uid': row['involvedObject']['uid'] = 'before-pod'
    elif case == 'wrong_reporter': row['source']['component'] = 'scheduler'
    elif case == 'wrong_container': row['involvedObject']['fieldPath'] = 'spec.containers{other}'
    elif case == 'pagination': event['metadata']['continue'] = 'more'
    elif case == 'missing': event['items'] = []
    elif case == 'duplicate': event['items'].append(copy.deepcopy(row))
    elif case == 'wrong_count': row['count'] = True
    else: admin['metadata']['resourceVersion'] = '43'
    if case != 'admin_disagrees': admin = copy.deepcopy(event)
    with pytest.raises(ValueError): review(data, event, admin)
