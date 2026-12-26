import copy
import unittest
import importlib.util
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "wrong_port_witness", Path(__file__).resolve().parents[1] / "demo/go-endpoint/wrong_port_witness.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
verify = MODULE.verify


def phase(name, generation, port):
    healthy = port == 8080
    uid = name + '-pod'
    rs = name + '-rs'
    ready = 'True' if healthy else 'False'
    container = {'name': 'checkout', 'image': 'python:3.12-slim', 'readinessProbe': {'httpGet': {'port': port, 'path': '/healthz'}}}
    template = {'metadata': {'labels': {'app': 'checkout-api'}}, 'spec': {'containers': [container]}}
    def owner(kind, uid):
        return [{'kind': kind, 'uid': uid, 'controller': True}]
    return {'deployment': {'metadata': {'uid': 'dep', 'generation': generation}, 'spec': {'replicas': 1, 'template': template, 'strategy': {'type': 'Recreate'}}, 'status': {'observedGeneration': generation, 'replicas': 1, 'updatedReplicas': 1, 'readyReplicas': int(healthy)}},
            'replicaset': {'metadata': {'uid': rs, 'ownerReferences': owner('Deployment', 'dep')}, 'spec': {'template': copy.deepcopy(template)}},
            'pod': {'metadata': {'uid': uid, 'name': uid, 'namespace': 'golden-demo', 'ownerReferences': owner('ReplicaSet', rs)}, 'spec': copy.deepcopy(template['spec']), 'status': {'phase': 'Running', 'podIP': '10.0.0.1', 'conditions': [{'type': 'Ready', 'status': ready}], 'containerStatuses': [{'name': 'checkout', 'ready': healthy, 'restartCount': 0, 'state': {'running': {}}}]}},
            'service': {'metadata': {'uid': 'svc'}, 'spec': {'selector': {'app': 'checkout-api'}, 'ports': [{'port': 8080, 'targetPort': 8080}]}},
            'endpointslices': {'metadata': {'resourceVersion': str(generation)}, 'items': [{'metadata': {'labels': {'kubernetes.io/service-name': 'checkout-api'}, 'ownerReferences': owner('Service', 'svc')}, 'ports': [{'port': 8080}], 'endpoints': [{'targetRef': {'kind': 'Pod', 'namespace': 'golden-demo', 'name': uid, 'uid': uid}, 'addresses': ['10.0.0.1'], 'conditions': {'ready': healthy}}]}]},
            'direct_probes': [{'uid': uid, 'port': 8080, 'exit_code': 0, 'http_status': 200}, {'uid': uid, 'port': 18081, 'exit_code': 7, 'http_status': 0}], 'service_probes': [200 if healthy else 0] * 3}


class WrongPortTests(unittest.TestCase):
    def setUp(self):
        self.data = {'before': phase('before', 1, 8080), 'during': phase('during', 2, 18081), 'after': phase('after', 3, 8080)}

    def test_three_phase_witness(self):
        result = verify(self.data)
        self.assertEqual(result['verdict'], 'MATCHED_WRONG_PORT_WITNESS')
        self.assertFalse(result['live_execution_authenticated'])

    def test_reject_contradictions(self):
        mutations = [
            lambda p: p['deployment']['status'].update(observedGeneration=1),
            lambda p: p['deployment']['spec']['template']['spec']['containers'][0].update(image='different'),
            lambda p: p['pod']['metadata']['ownerReferences'][0].update(uid='other'),
            lambda p: p['pod']['status']['containerStatuses'][0].update(restartCount=1),
            lambda p: p['endpointslices']['items'][0]['endpoints'][0]['conditions'].update(ready=True),
            lambda p: p['endpointslices']['items'][0]['endpoints'][0]['targetRef'].update(uid='other'),
            lambda p: p['direct_probes'][0].update(http_status=503),
            lambda p: p['direct_probes'][1].update(exit_code=28),
            lambda p: p['service_probes'].__setitem__(1, 200),
            lambda p: p['service']['spec']['ports'][0].update(targetPort=18081),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                data = copy.deepcopy(self.data)
                mutate(data['during'])
                with self.assertRaises(ValueError):
                    verify(data)

    def test_reject_reused_pod(self):
        self.data['after'] = phase('before', 3, 8080)
        with self.assertRaises(ValueError):
            verify(self.data)

    def test_reject_missing_phase(self):
        del self.data['after']
        with self.assertRaises(ValueError):
            verify(self.data)
