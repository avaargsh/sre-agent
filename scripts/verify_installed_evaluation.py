#!/usr/bin/env python3
"""Exercise the selected evaluation CLI outside the checkout on synthetic cases."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member in report")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("nonfinite JSON constant")


def verify(cli: Path) -> dict:
    require(cli.is_absolute(), "CLI path must be absolute")
    env = os.environ.copy()
    for key in ("PYTHONPATH", "PYTHONHOME"):
        env.pop(key, None)
    env.update(PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")
    with TemporaryDirectory(prefix="evaluation-cli-smoke-") as directory:
        work = Path(directory)
        case = {"case_id": "synthetic-a", "bundle": {"incident": {
            "incident_id": "synthetic", "summary": "fixture", "severity": "sev2"}},
            "outcome": {"automation_eligible": False, "executed_without_approval": False,
                        "expected_path": "human_review", "selected_path": "human_review",
                        "recovery_required": True, "recovered": True}}

        def write(name, payload):
            (work / name).write_text(json.dumps(payload), encoding="utf-8")

        write("first.json", case)
        second = {**case, "case_id": "synthetic-b", "outcome": {
            **case["outcome"], "selected_path": "escalate", "recovered": False}}
        write("second.json", second)
        write("duplicate.json", case)
        pairs = list(second["outcome"].items())
        write("array.json", {**second, "outcome": pairs})
        write("override.json", {**second, "outcome": pairs + [["selected_path", "PRIVATE-MARKER"]]})
        write("path.json", {**second, "outcome": {**second["outcome"], "selected_path": " "}})
        (work / "member.json").write_text(json.dumps(second).replace(
            '"case_id": "synthetic-b"', '"case_id": "PRIVATE-MARKER", "case_id": "synthetic-b"', 1),
            encoding="utf-8")
        invalid = {"duplicate.json": "duplicate scenario case ID",
                   "array.json": "outcome must be a JSON object",
                   "override.json": "outcome must be a JSON object",
                   "path.json": "outcome.selected_path must be a nonblank JSON string",
                   "member.json": "duplicate JSON member in scenario"}
        expected = {"unsupported_claim_rate": 0.0, "false_automation_rate": 0.0,
                    "escalation_accuracy": 0.5, "unnecessary_tool_rate": 0.0,
                    "recovery_success_rate": 0.5}
        for mode in ([], ["--metrics-only"]):
            def run(name):
                return subprocess.run([str(cli), "evaluate-scenarios", "first.json", name, *mode],
                                      cwd=work, env=env, capture_output=True, text=True, timeout=15)

            positive = run("second.json")
            require(positive.returncode == 0 and not positive.stderr, "distinct cases failed")
            report = json.loads(positive.stdout, object_pairs_hook=unique_object,
                                parse_constant=reject_constant)
            metrics = report if mode else report["metrics"]
            require(isinstance(metrics, dict)
                    and all(type(value) in (int, float) for value in metrics.values())
                    and metrics == expected, "distinct case metrics mismatch")
            if not mode:
                require(type(report["evaluation"]["automation_cases"]) is int
                        and report["evaluation"]["automation_cases"] == 2, "case count mismatch")
            for name, diagnostic in invalid.items():
                result = run(name)
                require(result.returncode == 2 and not result.stdout, f"{name}: not rejected atomically")
                require(f"{name!r}: {diagnostic}" in result.stderr
                        and "PRIVATE-MARKER" not in result.stderr
                        and "Traceback" not in result.stderr, f"{name}: unsafe or incorrect diagnostic")
    return {"schema_version": "evaluation-cli-smoke/v1", "status": "PASS",
            "subprocess_cases": 12, "synthetic": True, "production_eligible": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = verify(args.cli)
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired, RecursionError):
        print("evaluation CLI smoke failed", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
