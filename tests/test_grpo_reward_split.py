"""Training callback must never read validation/test labels."""
from dataclasses import replace

import pytest

from agentic_aiops import grpo_training as training


def ep(key, split):
    return training.SREEpisode(
        episode_id=key, fault_family=key, split=split, alert='Synthetic alert',
        observations=(training.Observation('e1', 'kubernetes.get_pods', 'Pod status'),),
        oracle=training.Oracle(True, 'cause', ('e1',)),
    )


@pytest.mark.parametrize('split', ['validation', 'test'])
def test_holdout_id_rejected_before_scoring(monkeypatch, split):
    train, held = ep('train-1', 'train'), ep('held-1', split)
    calls = []

    def score(episode, candidate):
        calls.append((episode.episode_id, candidate))
        return 1.0

    monkeypatch.setattr(training, 'score_completion', score)
    reward = training.make_trl_reward([train, held])
    # Validate the entire batch before scoring anything.
    with pytest.raises(ValueError, match='episode_id'):
        reward(['valid', 'held-out'], episode_id=['train-1', 'held-1'])
    assert calls == []
    assert reward(['a', 'b'], episode_id=['train-1', 'train-1']) == [1.0, 1.0]
    assert calls == [('train-1', 'a'), ('train-1', 'b')]


@pytest.mark.parametrize('episodes', [[], [ep('val', 'validation')], [ep('test', 'test')]])
def test_no_training_episode_rejected(episodes):
    with pytest.raises(ValueError, match='train'):
        training.make_trl_reward(episodes)


def test_duplicate_cross_split_identity_rejected():
    train = ep('shared', 'train')
    with pytest.raises(ValueError, match='duplicate episode_id'):
        training.make_trl_reward([train, replace(train, split='test')])


def test_invalid_split_rejected():
    with pytest.raises(ValueError, match='split'):
        training.make_trl_reward([ep('train-1', 'train'), ep('other', 'unknown')])
