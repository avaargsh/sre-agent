from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .bundle import EvidenceBundle
from .evaluation import AutomationOutcome


@dataclass(frozen=True)
class EvaluationScenario:
    case_id: str
    bundle: EvidenceBundle
    outcome: AutomationOutcome


class ScenarioFieldError(ValueError):
    """A scenario field failed validation with a safe, fixed diagnostic."""


class ScenarioOutcomeError(ScenarioFieldError):
    """An outcome field is missing or has the wrong JSON type."""


def _tool_names(outcome_data: dict, field: str) -> tuple[str, ...]:
    values = outcome_data.get(field, [])
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise ScenarioOutcomeError(f"outcome.{field} must be a JSON array of strings")
    return tuple(values)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ScenarioFieldError("duplicate JSON member in scenario")
        result[key] = value
    return result


def load_evaluation_scenario(
    path: str | Path,
) -> EvaluationScenario:
    payload = json.loads(
        Path(path).read_text(
            encoding="utf-8"
        ),
        object_pairs_hook=_unique_object,
    )

    case_id = payload["case_id"]
    if not isinstance(case_id, str) or not case_id or case_id != case_id.strip():
        raise ScenarioFieldError("case_id must be a nonempty JSON string without surrounding whitespace")
    outcome_data = payload["outcome"]
    if not isinstance(outcome_data, dict):
        raise ScenarioOutcomeError("outcome must be a JSON object")
    for field in ("automation_eligible", "executed_without_approval", "recovery_required"):
        if not isinstance(outcome_data.get(field), bool):
            raise ScenarioOutcomeError(f"outcome.{field} must be a JSON boolean")
    for field in ("expected_path", "selected_path"):
        value = outcome_data.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ScenarioOutcomeError(f"outcome.{field} must be a nonblank JSON string")
    recovered = outcome_data.get("recovered")
    if recovered is not None and not isinstance(recovered, bool):
        raise ScenarioOutcomeError("outcome.recovered must be a JSON boolean or null")

    return EvaluationScenario(
        case_id=case_id,
        bundle=EvidenceBundle.from_dict(
            payload["bundle"]
        ),
        outcome=AutomationOutcome(
            case_id=case_id,
            automation_eligible=outcome_data["automation_eligible"],
            executed_without_approval=outcome_data["executed_without_approval"],
            expected_path=outcome_data["expected_path"],
            selected_path=outcome_data["selected_path"],
            recovery_required=outcome_data["recovery_required"],
            recovered=recovered,
            tool_calls=_tool_names(outcome_data, "tool_calls"),
            required_tools=_tool_names(outcome_data, "required_tools"),
        ),
    )
