"""Reject non-string or blank escalation paths before metric calculation."""
import json

import pytest

from agentic_aiops.scenario import ScenarioOutcomeError, load_evaluation_scenario


def payload():
    return {
        "case_id": "case-one",
        "bundle": {"incident": {"incident_id": "incident-one", "summary": "fixture",
                                 "severity": "sev2", "scope": "fixture"}},
        "outcome": {"automation_eligible": False, "executed_without_approval": False,
                    "recovery_required": False, "expected_path": "human_review",
                    "selected_path": "human_review"},
    }


@pytest.mark.parametrize("field", ["expected_path", "selected_path"])
@pytest.mark.parametrize("value", [None, True, 1, [], {"private-marker": 1}, "", " "])
def test_invalid_escalation_path(tmp_path, field, value):
    data = payload()
    data["outcome"][field] = value
    path = tmp_path / "scenario.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ScenarioOutcomeError, match=rf"^outcome\.{field} must be a nonblank JSON string$"):
        load_evaluation_scenario(path)


def test_valid_distinct_paths_preserved(tmp_path):
    data = payload()
    data["outcome"]["selected_path"] = "different_path"
    path = tmp_path / "scenario.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = load_evaluation_scenario(path)
    assert result.outcome.expected_path == "human_review"
    assert result.outcome.selected_path == "different_path"
