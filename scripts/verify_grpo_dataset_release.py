#!/usr/bin/env python3
"""Verify a delivered three-way SRE GRPO dataset release receipt."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agentic_aiops.grpo_dataset_release import verify_dataset_release

_SPLITS = ("train", "validation", "test")


def _add_inputs(parser: argparse.ArgumentParser) -> None:
    for split in _SPLITS:
        parser.add_argument(f"--{split}-dataset", type=Path, required=True)
        parser.add_argument(f"--{split}-receipts", type=Path, required=True)
        parser.add_argument(f"--{split}-manifest", type=Path, required=True)
        for artifact in ("dataset", "receipts", "manifest"):
            parser.add_argument(
                f"--expected-{split}-{artifact}-sha256", required=True
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    _add_inputs(parser)
    parser.add_argument("--release-receipt", type=Path, required=True)
    parser.add_argument("--expected-release-receipt-sha256", required=True)
    args = parser.parse_args()

    datasets = {
        split: {
            "dataset": getattr(args, f"{split}_dataset"),
            "receipts": getattr(args, f"{split}_receipts"),
            "manifest": getattr(args, f"{split}_manifest"),
        }
        for split in _SPLITS
    }
    pins = {
        split: {
            artifact: getattr(args, f"expected_{split}_{artifact}_sha256")
            for artifact in ("dataset", "receipts", "manifest")
        }
        for split in _SPLITS
    }
    try:
        result = verify_dataset_release(
            args.release_receipt, datasets, pins,
            expected_release_receipt_sha256=args.expected_release_receipt_sha256,
        )
    except (OSError, ValueError, UnicodeError, TypeError) as exc:
        print(f"UNKNOWN: GRPO dataset release verification rejected: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
