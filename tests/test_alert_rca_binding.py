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
