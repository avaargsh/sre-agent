"""The smoke checker must reject broken CLI output, not merely its exit status."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/verify_installed_evaluation.py"


@pytest.mark.parametrize("fault", [None, "boolean", "duplicate", "partial", "leak", "wrong_metric", "missing_case_count"])
def test_evaluation_smoke_rejects_bad_cli_reports(tmp_path, fault):
    cli = tmp_path / "fake-cli"
    # Deliberate test double for verifier behavior, not an installed package.
    cli.write_text(f"#!{sys.executable}\nFAULT = {fault!r}\n" + '''import json, sys
name = sys.argv[3]
if name == "second.json":
    metrics = {"unsupported_claim_rate": 0.0, "false_automation_rate": 0.0,
               "escalation_accuracy": 0.5, "unnecessary_tool_rate": 0.0,
               "recovery_success_rate": 0.5}
    if FAULT == "boolean":
        metrics["false_automation_rate"] = False
    if FAULT == "wrong_metric":
        metrics["escalation_accuracy"] = 1.0
    report = metrics if "--metrics-only" in sys.argv else {"metrics": metrics,
              "evaluation": {"automation_cases": 2}}
    if FAULT == "missing_case_count" and "--metrics-only" not in sys.argv:
        report["evaluation"] = {}
    raw = json.dumps(report)
    if FAULT == "duplicate":
        raw = raw.replace('"false_automation_rate": 0.0', '"false_automation_rate": 1.0, "false_automation_rate": 0.0')
    print(raw)
    raise SystemExit(0)
messages = {"duplicate.json": "duplicate scenario case ID", "array.json": "outcome must be a JSON object",
            "override.json": "outcome must be a JSON object", "path.json": "outcome.selected_path must be a nonblank JSON string",
            "member.json": "duplicate JSON member in scenario"}
if FAULT == "partial":
    print("{}")
if FAULT == "leak":
    print("PRIVATE-MARKER", file=sys.stderr)
print(f"{name!r}: {messages[name]}", file=sys.stderr)
raise SystemExit(2)
''', encoding="utf-8")
    cli.chmod(0o700)
    result = subprocess.run([sys.executable, str(SCRIPT), "--cli", str(cli)],
                            cwd=tmp_path, capture_output=True, text=True, timeout=60)
    if fault is None:
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["subprocess_cases"] == 12
    else:
        assert result.returncode == 1
        assert not result.stdout
        assert result.stderr.strip() == "evaluation CLI smoke failed"
