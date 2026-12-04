import hashlib
import json
from pathlib import Path

import pytest

from agentic_aiops.oracle_receipt import package_crashloop_receipt

FILES = {
    "admin-before.json", "observer.json", "probe.txt", "admin-after.json",
    "events.json", "report.json",
}


def make_receipt():
    def phase(name, restart, app_id, backoffs):
        return {
            "resource_version": {"before": "101", "during": "102", "after": "103"}[name],
            "spec_sha256": "a" * 64,
            "app_restart_count": restart,
            "app_container_id": app_id,
            "witness_container_id": "containerd://witness-1",
            "backoff_event_uids": backoffs,
            "sha256": {filename: hashlib.sha256(f"{name}:{filename}".encode()).hexdigest()
                       for filename in FILES},
        }
    return {
        "schema_version": "sre.crashloop-lab/v1",
        "git_sha": "1" * 40,
        "target": {"Namespace": "sre-crashloop-lab", "Name": "recoverable-crash", "UID": "pod-uid-1"},
        "observations": {
            "before": phase("before", 0, "containerd://app-before", []),
            "during": phase("during", 1, "", ["event-backoff-1"]),
            "after": phase("after", 2, "containerd://app-after", ["event-backoff-1"]),
        },
        "verdict": "MATCHED_CONTROLLED_CRASHLOOP_RECOVERY",
        "native_reports_replayed": True,
        "source_authenticated": False,
        "live_execution_authenticated": False,
        "production_eligible": False,
        "execution_authorized": False,
    }


def write_receipt(path, payload):
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def run(path, out, case_id="crashloop-case-001"):
    return package_crashloop_receipt(path, case_id=case_id, output=out)


def test_packages_untrusted_receipt_as_source_bundle_without_oracle_label(tmp_path):
    source = tmp_path / "receipt.json"
    source_sha = write_receipt(source, make_receipt())
    output = tmp_path / "scenario.json"
    result = run(source, output)
    scenario = json.loads(output.read_text())
    bundle = scenario["bundle"]
    assert result["source_receipt_sha256"] == source_sha
    assert result["scenario_sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
    assert scenario["case_id"] == "crashloop-case-001"
    assert len(bundle["evidence"]) == 3
    assert [row["evidence_id"] for row in bundle["evidence"]] == ["ev-before", "ev-during", "ev-after"]
    assert all(row["source"] == "kubernetes" for row in bundle["evidence"])
    assert bundle["metadata"]["source"] == "oracle-lab-unverified"
    assert bundle["metadata"]["receipt_sha256"] == source_sha
    assert bundle["metadata"]["source_authenticated"] is False
    assert bundle["metadata"]["live_execution_authenticated"] is False
    assert scenario["outcome"] == {"status": "UNREVIEWED", "requires_independent_approval": True}
    serialized = json.dumps(scenario)
    assert "MATCHED_CONTROLLED_CRASHLOOP_RECOVERY" not in serialized
    assert "root_cause_id" not in serialized
    assert "oracle" not in bundle


@pytest.mark.parametrize("field,value", [
    ("native_reports_replayed", False),
    ("source_authenticated", True),
    ("live_execution_authenticated", True),
    ("production_eligible", True),
    ("execution_authorized", True),
])
def test_rejects_receipts_with_unexpected_attestation_flags(tmp_path, field, value):
    payload = make_receipt()
    payload[field] = value
    source = tmp_path / "receipt.json"
    write_receipt(source, payload)
    with pytest.raises(ValueError):
        run(source, tmp_path / "scenario.json")
    assert not (tmp_path / "scenario.json").exists()


def test_rejects_wrong_target_and_unexpected_fields(tmp_path):
    payload = make_receipt()
    payload["target"]["Name"] = "other-pod"
    source = tmp_path / "receipt.json"
    write_receipt(source, payload)
    with pytest.raises(ValueError, match="target"):
        run(source, tmp_path / "out.json")
    payload = make_receipt()
    payload["unexpected"] = True
    write_receipt(source, payload)
    with pytest.raises(ValueError, match="fields"):
        run(source, tmp_path / "out.json")


def test_rejects_phase_progression_and_witness_mismatch(tmp_path):
    variants = []
    payload = make_receipt()
    payload["observations"]["after"]["app_restart_count"] = 0
    variants.append(payload)
    payload = make_receipt()
    payload["observations"]["after"]["witness_container_id"] = "containerd://different"
    variants.append(payload)
    payload = make_receipt()
    payload["observations"]["during"]["spec_sha256"] = "b" * 64
    variants.append(payload)
    payload = make_receipt()
    payload["observations"]["after"]["resource_version"] = "102"
    variants.append(payload)
    for index, item in enumerate(variants):
        source = tmp_path / f"receipt-{index}.json"
        write_receipt(source, item)
        with pytest.raises(ValueError):
            run(source, tmp_path / f"out-{index}.json")


def test_rejects_missing_backoff_event_and_bad_source_digest(tmp_path):
    payload = make_receipt()
    payload["observations"]["during"]["backoff_event_uids"] = []
    source = tmp_path / "receipt.json"
    write_receipt(source, payload)
    with pytest.raises(ValueError, match="BackOff"):
        run(source, tmp_path / "out.json")
    payload = make_receipt()
    payload["observations"]["during"]["sha256"]["observer.json"] = "bad"
    write_receipt(source, payload)
    with pytest.raises(ValueError, match="sha256"):
        run(source, tmp_path / "out.json")


def test_rejects_duplicate_json_keys_and_symlinks(tmp_path):
    source = tmp_path / "receipt.json"
    source.write_text('{"schema_version":"wrong","schema_version":"sre.crashloop-lab/v1"}')
    with pytest.raises(ValueError, match="duplicate"):
        run(source, tmp_path / "out.json")
    real = tmp_path / "real.json"
    write_receipt(real, make_receipt())
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(ValueError):
        run(link, tmp_path / "out2.json")


def test_create_only_output_preserves_existing_file(tmp_path):
    source = tmp_path / "receipt.json"
    write_receipt(source, make_receipt())
    output = tmp_path / "scenario.json"
    output.write_bytes(b"previous approved data")
    with pytest.raises(FileExistsError):
        run(source, output)
    assert output.read_bytes() == b"previous approved data"


def test_invalid_case_id_and_oversized_receipt_rejected(tmp_path):
    source = tmp_path / "receipt.json"
    write_receipt(source, make_receipt())
    with pytest.raises(ValueError, match="case_id"):
        run(source, tmp_path / "out.json", "../bad")
    source.write_bytes(b" " * (256 * 1024 + 1))
    with pytest.raises(ValueError, match="oversized"):
        run(source, tmp_path / "out2.json")


def test_packaged_source_requires_a_separate_independent_approval(tmp_path):
    from agentic_aiops.grpo_import import import_scenario_episode
    from agentic_aiops.grpo_training import build_prompt, load_episodes

    source = tmp_path / "receipt.json"
    write_receipt(source, make_receipt())
    scenario_path = tmp_path / "scenario.json"
    package_crashloop_receipt(source, case_id="crashloop-case-001", output=scenario_path)
    scenario_sha = hashlib.sha256(scenario_path.read_bytes()).hexdigest()
    approval = {
        "schema_version": "sre.grpo.import-approval/v1",
        "case_id": "crashloop-case-001",
        "episode_id": "crashloop-episode-001",
        "fault_family": "crashloop-sentinel",
        "split": "train",
        "source_sha256": scenario_sha,
        "evidence_tools": {
            "ev-before": "kubernetes.get_pods",
            "ev-during": "kubernetes.get_pods",
            "ev-after": "kubernetes.get_pods",
        },
        "oracle": {
            "answerable": True,
            "root_cause_id": "controlled_crashloop",
            "required_evidence_ids": ["ev-during"],
        },
    }
    approval_path = tmp_path / "approval.json"
    approval_path.write_text(json.dumps(approval, sort_keys=True) + "\n")
    approval_sha = hashlib.sha256(approval_path.read_bytes()).hexdigest()
    episode_path = tmp_path / "episode.jsonl"
    receipt = import_scenario_episode(
        scenario_path, approval_path, expected_approval_sha256=approval_sha,
        output=episode_path,
    )
    episode, = load_episodes(episode_path)
    assert receipt["source_classification"] == "oracle-lab-unverified"
    assert receipt["independent_issuer_verified"] is False
    assert receipt["live_fault_injection_verified"] is False
    assert episode.oracle.root_cause_id == "controlled_crashloop"
    prompt = build_prompt(episode)
    assert "controlled_crashloop" not in prompt
    assert "MATCHED_CONTROLLED_CRASHLOOP_RECOVERY" not in prompt
    assert "ev-during" in prompt


def test_rejects_non_string_during_container_identity(tmp_path):
    payload = make_receipt()
    payload["observations"]["during"]["app_container_id"] = None
    source = tmp_path / "receipt.json"
    write_receipt(source, payload)
    with pytest.raises(ValueError, match="app_container_id"):
        run(source, tmp_path / "out.json")


@pytest.mark.parametrize("size", [97, 128])
def test_case_id_must_fit_import_contract_before_publication(tmp_path, size):
    source = tmp_path / "receipt.json"
    write_receipt(source, make_receipt())
    output = tmp_path / "scenario.json"
    with pytest.raises(ValueError, match="case_id"):
        run(source, output, "a" * size)
    assert not output.exists()


@pytest.mark.parametrize("phase", ["during", "after"])
def test_observation_must_fit_import_contract_before_publication(tmp_path, phase):
    payload = make_receipt()
    payload["observations"][phase]["backoff_event_uids"] = [
        f"event-{i:03d}-" + "x" * 100 for i in range(40)
    ]
    source = tmp_path / "receipt.json"
    write_receipt(source, payload)
    output = tmp_path / "scenario.json"
    with pytest.raises(ValueError, match="observation"):
        run(source, output)
    assert not output.exists()


def test_escaped_unicode_must_fit_serialized_observation_budget(tmp_path):
    payload = make_receipt()
    for item in payload["observations"].values():
        item["witness_container_id"] = "\U0001f600" * 300
    source = tmp_path / "receipt.json"
    write_receipt(source, payload)
    output = tmp_path / "scenario.json"
    with pytest.raises(ValueError, match="observation"):
        run(source, output)
    assert not output.exists()


def test_case_id_at_import_limit_remains_accepted(tmp_path):
    source = tmp_path / "receipt.json"
    write_receipt(source, make_receipt())
    output = tmp_path / "scenario.json"
    case_id = "a" * 96
    run(source, output, case_id)
    assert json.loads(output.read_text())["case_id"] == case_id


def test_observation_at_import_limit_remains_complete(tmp_path):
    payload = make_receipt()
    source = tmp_path / "receipt.json"
    write_receipt(source, payload)
    baseline = tmp_path / "baseline.json"
    run(source, baseline)
    observation = json.loads(baseline.read_text())["bundle"]["evidence"][1]["observation"]
    remaining = 4096 - len(observation)
    events = payload["observations"]["during"]["backoff_event_uids"]
    # Every added JSON string costs three characters for comma and quotes.
    while remaining > 131:
        events.append(f"ev-{len(events):03d}-".ljust(128, "x"))
        remaining -= 131
    assert remaining >= 4
    events.append("z" * (remaining - 3))
    write_receipt(source, payload)
    output = tmp_path / "scenario.json"
    run(source, output)
    observed = json.loads(output.read_text())["bundle"]["evidence"][1]["observation"]
    assert len(observed) == 4096
    assert json.loads(observed)["backoff_event_uids"] == events


def test_maximum_source_contract_round_trip_and_tamper_refusal(tmp_path):
    from agentic_aiops.grpo_import import import_scenario_episode
    from agentic_aiops.grpo_training import build_prompt, load_episodes, make_trl_reward, training_rows

    payload = make_receipt()
    source = tmp_path / "receipt.json"
    write_receipt(source, payload)
    baseline = tmp_path / "baseline.json"
    run(source, baseline)
    remaining = 4096 - len(json.loads(baseline.read_text())["bundle"]["evidence"][1]["observation"])
    events = payload["observations"]["during"]["backoff_event_uids"]
    while remaining > 131:
        events.append(f"ev-{len(events):03d}-".ljust(128, "x"))
        remaining -= 131
    assert remaining >= 4
    events.append("z" * (remaining - 3))
    write_receipt(source, payload)
    scenario = tmp_path / "scenario.json"
    case_id = "a" * 96
    package = run(source, scenario, case_id)
    observation = json.loads(scenario.read_text())["bundle"]["evidence"][1]["observation"]
    assert len(observation) == 4096
    approval = {
        "schema_version": "sre.grpo.import-approval/v1",
        "case_id": case_id,
        "episode_id": "held-out-crashloop-001",
        "fault_family": "crashloop-sentinel",
        "split": "test",
        "source_sha256": package["scenario_sha256"],
        "evidence_tools": {f"ev-{phase}": "kubernetes.get_pods" for phase in ("before", "during", "after")},
        "oracle": {"answerable": True, "root_cause_id": "controlled_crashloop",
                   "required_evidence_ids": ["ev-during"]},
    }
    approval_path = tmp_path / "approval.json"
    approval_sha = write_receipt(approval_path, approval)
    episode_path = tmp_path / "episode.jsonl"
    receipt = import_scenario_episode(scenario, approval_path, expected_approval_sha256=approval_sha,
                                      output=episode_path)
    episode, = load_episodes(episode_path)
    assert episode.observations[1].text == observation
    assert json.loads(episode.observations[1].text)["backoff_event_uids"] == events
    assert receipt["independent_issuer_verified"] is False
    assert observation in build_prompt(episode)
    assert "controlled_crashloop" not in build_prompt(episode)
    assert training_rows([episode]) == []
    with pytest.raises(ValueError, match="at least one train episode"):
        make_trl_reward([episode])

    # Preserve the exact approved content; a changed source must never publish.
    original = episode_path.read_bytes()
    scenario.write_bytes(scenario.read_bytes() + b" ")
    rejected = tmp_path / "rejected.jsonl"
    with pytest.raises(ValueError, match="source_sha256 mismatch"):
        import_scenario_episode(scenario, approval_path, expected_approval_sha256=approval_sha,
                                output=rejected)
    assert not rejected.exists()
    assert episode_path.read_bytes() == original

    from agentic_aiops.grpo_dataset_provenance import build_dataset_provenance

    receipts_path = tmp_path / "import-receipts.jsonl"
    receipts_path.write_text(json.dumps(receipt, sort_keys=True) + "\\n", encoding="utf-8")
    provenance_path = tmp_path / "episode.provenance.json"
    provenance = build_dataset_provenance(
        episode_path, receipts_path,
        expected_dataset_sha256=hashlib.sha256(episode_path.read_bytes()).hexdigest(),
        expected_receipts_sha256=hashlib.sha256(receipts_path.read_bytes()).hexdigest(),
        expected_split="test", output=provenance_path,
    )
    provenance_data = json.loads(provenance_path.read_text(encoding="utf-8"))
    assert provenance["episode_count"] == 1
    assert provenance_data["episodes"][0]["episode_id"] == episode.episode_id
    assert provenance_data["episodes"][0]["source_sha256"] == receipt["source_sha256"]
    assert provenance_data["episodes"][0]["approval_sha256"] == receipt["approval_sha256"]
    assert provenance_data["episodes"][0]["episode_sha256"] == receipt["episode_sha256"]
    assert provenance_data["source_authenticated"] is False
    assert provenance_data["training_admission_authorized"] is False
