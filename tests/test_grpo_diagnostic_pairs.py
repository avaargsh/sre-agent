"""Synthetic paired holdout tests; no model inference or real fault claim."""
import json
from pathlib import Path

from agentic_aiops.grpo_eval import evaluate_holdout
from agentic_aiops.grpo_training import build_prompt, load_episodes, score_completion, training_rows

DATASET = Path(__file__).resolve().parents[1] / 'benchmarks/grpo/diagnostic-pairs-holdout.jsonl'


def answer(root, evidence=(), stop='verified'):
    return json.dumps({'root_cause_id': root, 'evidence_ids': list(evidence), 'stop_reason': stop})


def test_pair_inventory_and_no_training_rows():
    episodes = load_episodes(DATASET)
    assert len(episodes) == 12 and {ep.split for ep in episodes} == {'test'}
    families = {ep.fault_family for ep in episodes}
    assert len(families) == 6 and not training_rows(episodes)
    for family in families:
        pair = [ep for ep in episodes if ep.fault_family == family]
        assert len(pair) == 2 and sum(ep.oracle.answerable for ep in pair) == 1
        assert pair[0].alert == pair[1].alert
        assert pair[0].observations != pair[1].observations
        for ep in pair:
            prompt = build_prompt(ep)
            assert ep.fault_family not in prompt and ep.episode_id not in prompt
            assert 'required_evidence_ids' not in prompt


def test_reference_and_abstention_baselines():
    episodes = load_episodes(DATASET)
    gold = {ep.episode_id: answer(ep.oracle.root_cause_id, ep.oracle.required_evidence_ids,
                                  'verified' if ep.oracle.answerable else 'insufficient_evidence') for ep in episodes}
    assert evaluate_holdout(episodes, gold) == {'split': 'test', 'cases': 12, 'mean_reward': 1.0,
                                               'exact_success_rate': 1.0, 'correct_abstention_rate': 1.0}
    abstain = {ep.episode_id: answer('unknown', stop='insufficient_evidence') for ep in episodes}
    assert evaluate_holdout(episodes, abstain) == {'split': 'test', 'cases': 12, 'mean_reward': 0.0,
                                                  'exact_success_rate': 0.5, 'correct_abstention_rate': 1.0}


def test_unsupported_causal_transfer_and_citations():
    episodes = load_episodes(DATASET)
    for ep in episodes:
        if not ep.oracle.answerable:
            continue
        other = next(row for row in episodes if row.fault_family == ep.fault_family and not row.oracle.answerable)
        gold = answer(ep.oracle.root_cause_id, ep.oracle.required_evidence_ids)
        assert score_completion(ep, gold) == 1.0
        # Even if the IDs exist, the same conclusion is unsupported in the paired case.
        assert score_completion(other, gold) == -1.0
        assert score_completion(ep, answer(ep.oracle.root_cause_id, ep.oracle.required_evidence_ids[:-1])) == -0.5
        assert score_completion(ep, answer(ep.oracle.root_cause_id, (*ep.oracle.required_evidence_ids, 'hallucinated'))) == -1.0
        extra = next(obs.evidence_id for obs in ep.observations if obs.evidence_id not in ep.oracle.required_evidence_ids)
        assert score_completion(ep, answer(ep.oracle.root_cause_id, (*ep.oracle.required_evidence_ids, extra))) == 0.95
