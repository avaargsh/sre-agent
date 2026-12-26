#!/usr/bin/env python3
"""Require a complete native PodList with zero checkout Pods."""
from pathlib import Path
import sys

from check_replay import read_bounded
from verify_capture import require, strict_json


def canonical(obj, fields):
    names = {key.casefold(): key for key in fields}
    return all(key.casefold() not in names or names[key.casefold()] == key for key in obj)


def verify(path):
    obj = strict_json(read_bounded(path, 2 << 20).decode("utf-8"))
    require(type(obj) is dict and obj.get("kind") == "PodList" and obj.get("apiVersion") == "v1"
            and canonical(obj, ("apiVersion", "kind", "metadata", "items")), "invalid native PodList")
    metadata = obj.get("metadata")
    require(type(metadata) is dict and canonical(metadata, ("resourceVersion", "continue", "remainingItemCount")),
            "invalid PodList metadata")
    rv, remaining = metadata.get("resourceVersion"), metadata.get("remainingItemCount", 0)
    require(type(rv) is str and rv not in ("", "0") and len(rv.encode("utf-8")) <= 256
            and metadata.get("continue", "") == "" and type(remaining) is int and remaining == 0
            and obj.get("items") == [], "incomplete or nonempty PodList")


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            sys.exit(2)
        verify(Path(sys.argv[1]))
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        print("UNKNOWN: invalid zero-Pod lab evidence", file=sys.stderr)
        sys.exit(3)
