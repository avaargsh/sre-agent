"""Source-inventory checks, not a live Kubernetes acceptance suite."""
import copy
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts/audit_fault_catalog.py"
CATALOG = "benchmarks/fault-catalog.json"


@pytest.fixture
def module(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    spec = importlib.util.spec_from_file_location("audit_fault_catalog", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def staged(tmp_path):
    data = json.loads((REPO / CATALOG).read_text())
    paths = {CATALOG, "benchmarks/grpo/diagnostic-pairs-holdout.jsonl",
             "benchmarks/grpo/synthetic-episodes.jsonl", "cmd/sre-agent/main.go"}
    for record in data["cases"]:
        if record["lab"]:
            paths.update(record["lab"]["scripts"])
            paths.add(record["lab"]["workflow"])
            if "python_entrypoint" in record["lab"]:
                paths.add("scripts/audit_python_lab.py")
                paths.add(record["lab"]["python_entrypoint"])
                paths.update(record["lab"]["support_files"])
            for field in ("independent_evaluator", "fixture"):
                if field in record["lab"]:
                    paths.add(record["lab"][field])
    for rel in paths:
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, target)
    return tmp_path, data


def rewrite(root, data):
    (root / CATALOG).write_text(json.dumps(data))


def test_inventory_reports_separate_maturity_levels(module):
    report = module.audit(REPO)
    assert report["target_count"] == 17
    assert report["coverage_counts"] == {"oracle_lab": 13, "signal_lab": 0, "synthetic": 2, "planned": 2}
    assert report["synthetic_holdout_episodes"] == 12
    assert report["synthetic_training_episodes"] == 1
    assert report["unassigned_control_episodes"] == ["synthetic-unresolved-001"]
    assert report["live_acceptance"] == "NOT_ASSESSED"
    assert report["live_verified_case_count"] is None
    assert report["production_eligible"] is False
    assert report["execution_authorized"] is False
    assert len({r["id"] for r in report["cases"]}) == 17
    assert all(r["live_acceptance"] == "NOT_ASSESSED" for r in report["cases"])
    assert len(report["source_sha256"][CATALOG]) == 64


@pytest.mark.parametrize("problem", ["duplicate_case", "extra_live_claim", "missing_workflow",
                                       "wrong_harness", "wrong_marker", "unsafe_path",
                                       "missing_dataset_family", "duplicated_family", "reclassify"])
def test_catalog_rejects_unsupported_claims(module, staged, problem):
    root, data = staged
    first = data["cases"][0]
    synthetic = [r for r in data["cases"] if r["coverage"] == "synthetic"]
    if problem == "duplicate_case":
        data["cases"][1]["id"] = first["id"]
    elif problem == "extra_live_claim":
        first["live_verified"] = True
    elif problem == "missing_workflow":
        (root / first["lab"]["workflow"]).unlink()
    elif problem == "wrong_harness":
        path = root / first["lab"]["workflow"]
        path.write_text(path.read_text().replace(first["lab"]["scripts"][0], "demo/fake.sh"))
    elif problem == "wrong_marker":
        first["lab"]["markers"][0] = "nonexistent_evidence_marker"
    elif problem == "unsafe_path":
        first["lab"]["scripts"][0] = "../run-kind.sh"
    elif problem == "missing_dataset_family":
        synthetic[0]["dataset"]["family"] = "fake-family"
    elif problem == "duplicated_family":
        synthetic[1]["dataset"] = copy.deepcopy(synthetic[0]["dataset"])
    elif problem == "reclassify":
        synthetic[0]["coverage"] = "oracle_lab"
    rewrite(root, data)
    with pytest.raises((ValueError, OSError)):
        module.audit(root)


def test_rejects_cross_file_training_holdout_leakage(module, staged):
    root, _ = staged
    holdout = root / "benchmarks/grpo/diagnostic-pairs-holdout.jsonl"
    train = root / "benchmarks/grpo/synthetic-episodes.jsonl"
    row = json.loads(holdout.read_text().splitlines()[0])
    row["episode_id"] = "leaked-holdout"
    row["split"] = "train"
    train.write_text(train.read_text() + json.dumps(row) + "\n")
    with pytest.raises(ValueError):
        module.audit(root)


def test_source_cli_human_and_machine_output():
    for format in ("json", "markdown"):
        result = subprocess.run([sys.executable, str(SCRIPT), "--repo", str(REPO), "--format", format],
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr
        if format == "json":
            assert json.loads(result.stdout)["live_acceptance"] == "NOT_ASSESSED"
        else:
            assert "17" in result.stdout and "NOT_ASSESSED" in result.stdout
            assert "scale-zero" in result.stdout


def test_rejects_cross_file_renamed_normalized_observation_leakage(module, staged):
    root, _ = staged
    holdout = root / "benchmarks/grpo/diagnostic-pairs-holdout.jsonl"
    train = root / "benchmarks/grpo/synthetic-episodes.jsonl"
    row = json.loads(holdout.read_text().splitlines()[0])
    row.update(episode_id="leaked-with-other-family", fault_family="renamed-family", split="train")
    train.write_text(train.read_text() + json.dumps(row) + "\n")
    with pytest.raises(ValueError):
        module.audit(root)


def test_exact_revision_guard_rejects_wrong_checkout():
    result = subprocess.run([sys.executable, str(SCRIPT), "--repo", str(REPO),
                             "--expected-sha", "0" * 40], capture_output=True, text=True, timeout=10)
    assert result.returncode == 3 and not result.stdout and "UNKNOWN" in result.stderr


def test_ci_publishes_separate_source_audit():
    workflow = (REPO / ".github/workflows/test.yml").read_text()
    assert 'python scripts/audit_fault_catalog.py --repo . --expected-sha "${{ github.sha }}"' in workflow
    assert 'name: sre-fault-catalog-${{ matrix.python-version }}-${{ github.sha }}' in workflow
    assert 'Upload source inventory (not live acceptance)' in workflow


@pytest.mark.parametrize("field", ["independent_evaluator", "fixture"])
def test_missing_crashloop_support_rejected(module, staged, field):
    root, data = staged
    case = next(row for row in data["cases"] if row["id"] == "pod-crashloop")
    (root / case["lab"][field]).unlink()
    with pytest.raises((ValueError, OSError)):
        module.audit(root)


@pytest.mark.parametrize("case, family", [("scheduling-cpu", "holdout-scheduling-cpu"),
                                           ("missing-pvc", "holdout-volume-missing-claim"),
                                           ("readiness-wrong-port", "holdout-readiness-port"),
                                           ("invalid-app-config", "holdout-crash-invalid-config")])
def test_scheduler_lab_retains_synthetic_holdout_identity(module, case, family):
    report = module.audit(REPO)
    row = next(r for r in report["cases"] if r["id"] == case)
    assert row["coverage"] == "oracle_lab"
    assert row["dataset"] == {"kind": "paired_holdout", "family": family}
    assert len(row["episode_ids"]) == 2
    assert row["live_acceptance"] == "NOT_ASSESSED"


@pytest.mark.parametrize("mutation", ["missing_dependency", "comment_only_command"])
def test_wrong_port_python_source_dependency_gate(module, staged, mutation):
    root, data = staged
    row = next(r for r in data["cases"] if r["id"] == "readiness-wrong-port")
    if mutation == "missing_dependency":
        (root / "demo/go-endpoint/wrong_port_event.py").unlink()
    else:
        path = root / row["lab"]["python_entrypoint"]
        path.write_text(path.read_text().replace("'evaluate-endpoints'", "'fake-command'") + "\n# evaluate-endpoints\n")
    with pytest.raises((ValueError, OSError)):
        module.audit(root)


@pytest.mark.parametrize("mutation", ["missing_app_source", "missing_workflow_replay", "comment_only_replay", "missing_replay_declaration"])
def test_invalid_config_source_dependency_gate(module, staged, mutation):
    root, data = staged
    row = next(r for r in data["cases"] if r["id"] == "invalid-app-config")
    if mutation == "missing_app_source":
        (root / "demo/go-observe/invalid_app_config.py").unlink()
    elif mutation == "missing_workflow_replay":
        path = root / row["lab"]["workflow"]
        path.write_text(path.read_text().replace("python3 demo/go-observe/invalid_config_oracle.py", "# python3 demo/go-observe/invalid_config_oracle.py"))
    elif mutation == "comment_only_replay":
        path = root / row["lab"]["python_replay"]
        path.write_text(path.read_text().replace("'replay-events'", "'fake-command'") + "\n# replay-events\n")
    else:
        row["lab"]["native_commands"].remove("replay-events")
        rewrite(root, data)
    with pytest.raises((ValueError, OSError)):
        module.audit(root)


def test_memory_lab_retains_synthetic_training_identity(module):
    report = module.audit(REPO)
    row = next(r for r in report["cases"] if r["id"] == "pod-memory-limit")
    assert row["coverage"] == "oracle_lab"
    assert row["dataset"] == {"kind": "synthetic_train", "family": "pod-memory-limit"}
    assert len(row["episode_ids"]) == 1
    assert row["live_acceptance"] == "NOT_ASSESSED"
    assert report["model_training_verified"] is False
    assert row["lab"]["fixture"] in report["source_sha256"]


@pytest.mark.parametrize("mutation", ["missing_fixture", "wrong_mode", "missing_replay", "comment_only_replay", "missing_native_verify",
                                          "comment_only_native_verify", "missing_native_declaration"])
def test_memory_lab_source_gate(module, staged, mutation):
    root, data = staged
    row = next(r for r in data["cases"] if r["id"] == "pod-memory-limit")
    if mutation == "missing_fixture":
        (root / row["lab"]["fixture"]).unlink()
    elif mutation == "missing_native_declaration":
        row["lab"]["native_commands"].remove("verify-pod-report")
        rewrite(root, data)
    elif mutation in {"missing_native_verify", "comment_only_native_verify"}:
        path = root / row["lab"]["independent_evaluator"]
        text = path.read_text().replace('"verify-pod-report"', '"fake-command"')
        if mutation == "comment_only_native_verify":
            text += '\n# subprocess.run([str(native), "verify-pod-report"])\n'
        path.write_text(text)
    else:
        path = root / row["lab"]["workflow"]
        text = path.read_text()
        if mutation == "wrong_mode":
            text = text.replace("POD_LIFECYCLE_SCENARIO: memory-limit", "POD_LIFECYCLE_SCENARIO: crashloop")
        elif mutation == "missing_replay":
            text = text.replace("verify --scenario memory-limit", "verify --scenario crashloop")
        else:
            text = text.replace("python3 demo/go-observe/pod-crashloop-oracle.py verify", "# python3 demo/go-observe/pod-crashloop-oracle.py verify")
        path.write_text(text)
    with pytest.raises((ValueError, OSError)):
        module.audit(root)


def test_liveness_lab_has_no_training_claim(module):
    report = module.audit(REPO)
    row = next(r for r in report["cases"] if r["id"] == "liveness-restart-storm")
    assert row["coverage"] == "oracle_lab"
    assert row["dataset"] is None and row["episode_ids"] == []
    assert row["live_acceptance"] == "NOT_ASSESSED"
    assert row["lab"]["fixture"] in report["source_sha256"]


@pytest.mark.parametrize("mutation", ["missing_fixture", "wrong_mode", "missing_replay", "missing_stable_capture"])
def test_liveness_source_gate(module, staged, mutation):
    root, data = staged
    row = next(r for r in data["cases"] if r["id"] == "liveness-restart-storm")
    if mutation == "missing_fixture":
        (root / row["lab"]["fixture"]).unlink()
    elif mutation == "missing_stable_capture":
        path = root / row["lab"]["scripts"][0]
        path.write_text(path.read_text().replace("capture_phase stable", "capture_phase after"))
    else:
        path = root / row["lab"]["workflow"]
        value = path.read_text()
        if mutation == "wrong_mode":
            value = value.replace("POD_LIFECYCLE_SCENARIO: liveness", "POD_LIFECYCLE_SCENARIO: crashloop")
        else:
            value = value.replace("verify --scenario liveness", "verify --scenario crashloop")
        path.write_text(value)
    with pytest.raises((ValueError, OSError)):
        module.audit(root)
