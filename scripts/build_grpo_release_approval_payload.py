#!/usr/bin/env python3
"""Emit canonical unsigned payload bytes for an independent GRPO release signer."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from agentic_aiops.grpo_dataset_approval import (
    build_release_approval_payload,
    canonical_approval_payload,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-receipt", type=Path, required=True)
    parser.add_argument("--expected-release-receipt-sha256", required=True)
    parser.add_argument("--approval-id", required=True)
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--approver-id", required=True)
    args = parser.parse_args()
    try:
        payload = build_release_approval_payload(
            args.release_receipt,
            expected_release_receipt_sha256=args.expected_release_receipt_sha256,
            approval_id=args.approval_id,
            key_id=args.key_id,
            approver_id=args.approver_id,
        )
        sys.stdout.buffer.write(canonical_approval_payload(payload))
    except (OSError, ValueError, UnicodeError) as exc:
        print(f"UNKNOWN: release approval payload rejected: {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
