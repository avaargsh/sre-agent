#!/usr/bin/env python3
"""Audit train/holdout separation before SRE model experiments."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agentic_aiops.grpo_dataset_audit import audit_dataset_separation


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit SRE GRPO train/holdout dataset separation"
    )
    parser.add_argument("--training-dataset", type=Path, required=True)
    parser.add_argument("--expected-training-sha256", required=True)
    parser.add_argument("--holdout-dataset", type=Path, required=True)
    parser.add_argument("--expected-holdout-sha256", required=True)
    parser.add_argument(
        "--holdout-split", choices=("validation", "test"), default="test"
    )
    args = parser.parse_args()

    try:
        report = audit_dataset_separation(
            args.training_dataset,
            args.holdout_dataset,
            expected_training_sha256=args.expected_training_sha256,
            expected_holdout_sha256=args.expected_holdout_sha256,
            holdout_split=args.holdout_split,
        )
    except (OSError, ValueError, UnicodeError) as exc:
        print(f"UNKNOWN: dataset separation rejected: {exc}", file=sys.stderr)
        return 3

    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
