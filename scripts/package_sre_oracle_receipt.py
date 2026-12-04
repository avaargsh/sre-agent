#!/usr/bin/env python3
"""Package an untrusted controlled CrashLoop receipt for independent review."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agentic_aiops.oracle_receipt import package_crashloop_receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = package_crashloop_receipt(
            args.receipt, case_id=args.case_id, output=args.output
        )
    except (OSError, ValueError, UnicodeError) as exc:
        print(f"UNKNOWN: Oracle receipt package rejected: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
