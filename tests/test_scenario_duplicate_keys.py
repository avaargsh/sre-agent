"""Reject ambiguous scenario JSON before evaluating any claims or outcomes."""
import json

import pytest

from agentic_aiops.scenario import ScenarioFieldError, load_evaluation_scenario


def scenario_json():
    return json.dumps({
        "case_id": "case-one",
        "bundle": {"incident": {"incident_id": "incident-one", "summary": "fixture",
                                 "severity": "sev2", "scope": "fixture"},
                   "metadata": {"source": "fixture"}},
        "outcome": {"automation_eligible": False, "executed_without_approval": False,
                    "recovery_required": True, "recovered": True,
                    "expected_path": "human_review", "selected_path": "human_review"},
    })


@pytest.mark.parametrize(("original", "ambiguous"), [
    ('"case_id": "case-one"', '"case_id": "private-marker", "case_id": "case-one"'),
    ('"recovered": true', '"recovered": false, "recovered": true'),
    ('"source": "fixture"', '"source": "private-marker", "source": "fixture"'),
])
def test_duplicate_json_members_are_rejected(tmp_path, original, ambiguous):
    raw = scenario_json()
    assert raw.count(original) == 1
    path = tmp_path / "scenario.json"
    path.write_text(raw.replace(original, ambiguous), encoding="utf-8")
    with pytest.raises(ScenarioFieldError, match="^duplicate JSON member in scenario$"):
        load_evaluation_scenario(path)


def test_unambiguous_scenario_still_loads(tmp_path):
    path = tmp_path / "scenario.json"
    path.write_text(scenario_json(), encoding="utf-8")
    result = load_evaluation_scenario(path)
    assert result.case_id == "case-one"
    assert result.outcome.recovered is True
