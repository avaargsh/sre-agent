#!/usr/bin/env python3
"""Build a pinned provenance manifest for an assembled SRE GRPO JSONL dataset."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from agentic_aiops.grpo_dataset_provenance import build_dataset_provenance

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--receipts", type=Path, required=True)
    parser.add_argument("--expected-dataset-sha256", required=True)
    parser.add_argument("--expected-receipts-sha256", required=True)
    parser.add_argument("--split", choices=("train", "validation", "test"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = build_dataset_provenance(
            args.dataset, args.receipts,
            expected_dataset_sha256=args.expected_dataset_sha256,
            expected_receipts_sha256=args.expected_receipts_sha256,
            expected_split=args.split, output=args.output,
        )
    except (OSError, ValueError, UnicodeError) as exc:
        print(f"UNKNOWN: dataset provenance rejected: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(result, sort_keys=True))
    return 0

if __name__ == "__main__":
    sys.exit(main())
