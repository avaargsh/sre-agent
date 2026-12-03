"""Synthetic alert-report binding tests; no live alert or cluster."""
import copy
import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'demo/go-observe/verify_alert_rca.py'


def load():
    spec = importlib.util.spec_from_file_location('alert_rca_binding', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def inputs():
    incident = {'incident_id': 'alert-test', 'summary': 'test alert', 'severity': 'sev2', 'scope': 'namespace=demo,deployment=checkout'}
    evidence = [{'evidence_id': 'obs-k', 'source': 'kubernetes', 'observation': 'two pods'},
                {'evidence_id': 'obs-p', 'source': 'prometheus', 'observation': 'one sample'}]
    bundle = {'incident': incident, 'evidence': evidence, 'hypotheses': [], 'metadata': {'bundle_sha256': 'a'*64}}
    review = {'schema_version': 'sre.alert-evidence-review/v1', 'status': 'STRUCTURALLY_LINKED',
              'incident_id': 'alert-test', 'canonical_bundle_sha256': 'a'*64, 'evidence_count': 2,
              'source_authenticated': False, 'authorizes_execution': False,
              'root_cause_verified': False, 'recovery_verified': False}
    report = {'schema_version': 'rca-report/v1', 'incident': copy.deepcopy(incident),
              'evidence': copy.deepcopy(evidence), 'hypotheses': [], 'duplicate_evidence_ids': [],
              'independently_verified': False, 'execution_authorized': False}
    return bundle, review, report


@pytest.mark.parametrize('fault', [None, 'incident', 'evidence', 'hypothesis', 'authority', 'review_authority', 'bundle_digest', 'count_type'])
def test_binding(inputs, fault):
    bundle, review, report = inputs
    if fault == 'incident': report['incident']['incident_id'] = 'different'
    elif fault == 'evidence': report['evidence'][0]['observation'] = 'fabricated'
    elif fault == 'hypothesis': report['hypotheses'] = [{'supplied_status': 'supported'}]
    elif fault == 'authority': report['execution_authorized'] = True
    elif fault == 'review_authority': review['root_cause_verified'] = True
    elif fault == 'bundle_digest': review['canonical_bundle_sha256'] = 'b'*64
    elif fault == 'count_type': review['evidence_count'] = 2.0
    module = load()
    if fault is None:
        module.verify(bundle, review, report)
    else:
        with pytest.raises(ValueError):
            module.verify(bundle, review, report)


@pytest.mark.parametrize('desired,ready,generation,observed,pods,expected', [
    (0, 0, 2, 2, [], 'alert-scale-zero'),
    (2, 0, 1, 1, ['Running', 'Running'], 'alert-zero-ready-running'),
    (2, 2, 1, 1, ['Running', 'Running'], None),
    (0, 0, 2, 1, [], None),
    (0, 0, 2, 2, ['Running'], None),
    (2, 0, 1, 1, ['Pending', 'Running'], None),
    (2, 0, 1, 1, ['Running'], None),
    (2, 0, 2, 1, ['Running', 'Running'], None),
])
def test_candidates(inputs, desired, ready, generation, observed, pods, expected):
    import json
    bundle, review, report = inputs
    bundle['evidence'][0]['attributes'] = {
        'desired_replicas': str(desired), 'ready_replicas': str(ready),
        'generation': str(generation), 'observed_generation': str(observed),
        'pods_json': json.dumps([{'uid': f'uid-{i}', 'name': f'pod-{i}', 'phase': phase}
                                 for i, phase in enumerate(pods)]),
    }
    report['evidence'] = copy.deepcopy(bundle['evidence'])
    module = load()
    result = module.diagnostic_hypotheses(bundle)
    assert [item['hypothesis_id'] for item in result] == ([expected] if expected else [])
    if expected:
        assert result[0]['status'] == 'unverified'
        assert result[0]['evidence_ids'] == ['obs-k']
        report['hypotheses'] = [{
            'hypothesis_id': expected, 'statement': result[0]['statement'],
            'supplied_status': 'unverified', 'evidence_ids': ['obs-k'],
            'missing_evidence_ids': [], 'ambiguous_evidence_ids': [], 'references_resolved': True,
        }]
    module.verify(bundle, review, report, worker_schema='sre.alert-worker/v2')
    if expected:
        for change in ('omitted', 'fabricated', 'promoted', 'wrong_ref', 'unresolved', 'extra_authority', 'boolean_alias'):
            corrupted = copy.deepcopy(report)
            if change == 'omitted':
                corrupted['hypotheses'] = []
            elif change == 'fabricated':
                corrupted['hypotheses'][0]['statement'] = 'Definitely caused by probe failure'
            elif change == 'promoted':
                corrupted['hypotheses'][0]['supplied_status'] = 'supported'
            elif change == 'wrong_ref':
                corrupted['hypotheses'][0]['evidence_ids'] = ['obs-p']
            elif change == 'extra_authority':
                corrupted['root_cause_verified'] = True
            else:
                corrupted['hypotheses'][0]['references_resolved'] = 1 if change == 'boolean_alias' else False
            with pytest.raises(ValueError):
                module.verify(bundle, review, corrupted, worker_schema='sre.alert-worker/v2')


@pytest.mark.parametrize('fault', ['invalid_counter', 'future_generation', 'duplicate_pod',
                                   'duplicate_key', 'duplicate_evidence', 'invented_hypothesis'])
def test_candidate_input_rejected(inputs, fault):
    bundle, _, _ = inputs
    attrs = {'desired_replicas': '2', 'ready_replicas': '0', 'generation': '1',
             'observed_generation': '1',
             'pods_json': '[{"uid":"u1","name":"one","phase":"Running"},'
                          '{"uid":"u2","name":"two","phase":"Running"}]'}
    bundle['evidence'][0]['attributes'] = attrs
    if fault == 'invalid_counter':
        attrs['desired_replicas'] = '02'
    elif fault == 'future_generation':
        attrs['observed_generation'] = '2'
    elif fault == 'duplicate_pod':
        attrs['pods_json'] = attrs['pods_json'].replace('"u2"', '"u1"')
    elif fault == 'duplicate_key':
        attrs['pods_json'] = attrs['pods_json'].replace('"uid":"u1"', '"uid":"u1","uid":"u3"')
    elif fault == 'duplicate_evidence':
        bundle['evidence'][1]['evidence_id'] = 'obs-k'
    else:
        bundle['hypotheses'] = [{'status': 'supported'}]
    with pytest.raises(ValueError):
        load().diagnostic_hypotheses(bundle)
