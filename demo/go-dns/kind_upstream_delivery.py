"""Exact checkout and external run pins for offline Kind evidence delivery.

This runs on the producer/reviewer host, never inside the lab Pods.
The pins are content bindings, not independent source authentication.
"""
import re
from pathlib import Path
import sys

REPO = Path(__file__).resolve().parents[2]

# Reuse the existing exact-tree and guarded artifact I/O primitives.
sys.path.insert(0, str(REPO / "scripts"))
try:
    from verify_exact_tree import git, hidden_index_entries
    from verify_ci_evidence_bundle import publish_report, read_regular
finally:
    sys.path.pop(0)


def revision(expected_sha, run_id=None, run_attempt=None, *, repo=REPO):
    if not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", expected_sha):
        raise ValueError("expected full lowercase Git commit SHA")
    if (run_id is None) != (run_attempt is None):
        raise ValueError("run ID and attempt must be supplied together")
    if run_id is not None and (
        not isinstance(run_id, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id)
        or not isinstance(run_attempt, str) or not re.fullmatch(r"[1-9][0-9]{0,9}", run_attempt)
    ):
        raise ValueError("invalid run ID or attempt")
    if git(repo, "rev-parse", "HEAD") != expected_sha:
        raise ValueError("checkout HEAD differs from expected SHA")
    if hidden_index_entries(repo) or git(repo, "status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("exact clean Git checkout required")
    tree = git(repo, "rev-parse", "HEAD^{tree}")
    if not re.fullmatch(r"[0-9a-f]{40}", tree):
        raise ValueError("invalid Git tree SHA")
    return {"git_sha": expected_sha, "git_tree": tree,
            "run_id": run_id, "run_attempt": run_attempt}


def destination(path, *, repo=REPO):
    path = Path(path)
    if path.exists() or path.is_symlink():
        raise ValueError("proof output already exists")
    if not path.parent.is_dir():
        raise ValueError("proof output parent must exist")
    if path.parent.resolve().is_relative_to(repo.resolve()):
        raise ValueError("proof output must be outside the source checkout")
    return path


def add_revision_arguments(parser):
    parser.add_argument("--expected-sha", required=True, help="independently expected exact Git commit")
    parser.add_argument("--run-id", help="externally selected workflow run ID (omit for manual capture)")
    parser.add_argument("--run-attempt", help="externally selected workflow run attempt")
