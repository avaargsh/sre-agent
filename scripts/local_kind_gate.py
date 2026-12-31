#!/usr/bin/env python3
"""Capture disposable Endpoint/DNS evidence, or review a separate frozen copy.

Local evidence is deliberately not hosted CI evidence or production approval.
Run on a dedicated, trusted Linux Docker host, never a production cluster.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile

if __name__ == "__main__":
    # The entrypoint must not create ignored bytecode before its source check.
    sys.dont_write_bytecode = True

from verify_ci_evidence_bundle import publish_report, read_regular
from verify_exact_tree import git, hidden_index_entries

REPO = Path(__file__).resolve().parents[1]
CASES = {
    "endpoint": ("golden-endpoint", "SRE_ENDPOINT_PROOF_DIR", "demo/go-endpoint/run-kind.sh"),
    "dns": ("golden-dns", "SRE_DNS_PROOF_DIR", "demo/go-dns/run-kind.sh"),
}
CAPTURE_SCHEMA = "sre.local-kind-capture/v1"
LIMIT = 16 * 1024 * 1024


def revision(sha, tree):
    if any(not re.fullmatch(r"[0-9a-f]{40}", value) for value in (sha, tree)):
        raise ValueError("expected full lowercase commit and tree SHAs")
    if (git(REPO, "rev-parse", "HEAD") != sha or
            git(REPO, "rev-parse", "HEAD^{tree}") != tree):
        raise ValueError("checkout does not match independently expected commit and tree")
    if hidden_index_entries(REPO) or git(REPO, "status", "--porcelain", "--untracked-files=all",
                                      "--ignored=matching"):
        raise ValueError("exact clean Git checkout required (including ignored files)")
    return {"git_sha": sha, "git_tree": tree}


def invoke(argv, *, env=None, timeout=60, log=None):
    if log is None:
        return subprocess.run(argv, cwd=REPO, env=env, timeout=timeout, check=True,
                              capture_output=True, text=True).stdout.strip()
    with log.open("xb") as stream:
        with subprocess.Popen(argv, cwd=REPO, env=env, start_new_session=True,
                              stdout=stream, stderr=subprocess.STDOUT) as process:
            try:
                code = process.wait(timeout=timeout)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                # A timed-out Bash producer can have a live kubectl proxy.
                # Terminate its entire process group before deleting the lab.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                raise
            if code:
                raise subprocess.CalledProcessError(code, argv)


def clean_environment():
    # Lab Python assertions and fresh-wheel imports must not inherit overrides
    # from the operator's development shell.
    return {key: value for key, value in os.environ.items()
            if not key.startswith(("PYTHON", "PIP_"))} | {
                "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
                "PIP_CONFIG_FILE": os.devnull,
            }


def preflight(case):
    missing = [name for name in ("docker", "kind", "kubectl", "go", "python3",
                                  "bash", "curl", "base64", "git") if not shutil.which(name)]
    if missing:
        raise ValueError("missing required host tools: " + ", ".join(missing))
    if not sys.platform.startswith("linux"):
        raise ValueError("a dedicated Linux Docker host is required")
    # Do not allow an ambient remote Docker endpoint or a non-Docker Kind provider.
    if os.environ.get("DOCKER_HOST") or os.environ.get("DOCKER_CONTEXT"):
        raise ValueError("unset DOCKER_HOST and DOCKER_CONTEXT; select a local Unix-socket Docker context")
    endpoint = invoke(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"])
    if not endpoint.startswith("unix:///"):
        raise ValueError("Docker context must select a local Unix socket")
    invoke(["docker", "info", "--format", "{{.ServerVersion}}"])
    env = {**clean_environment(), "KIND_EXPERIMENTAL_PROVIDER": "docker"}
    clusters = invoke(["kind", "get", "clusters"], env=env).splitlines()
    if CASES[case][0] in clusters:
        raise ValueError("reserved Kind cluster already exists; refusing reuse or deletion")
    return env


def fresh_dir(path):
    path = path.absolute()
    parent = path.parent.resolve(strict=True)
    if parent.is_relative_to(REPO):
        raise ValueError("output must be outside the source checkout")
    path = parent / path.name
    path.mkdir(mode=0o700)  # no exist_ok; rejects even a dangling symlink
    return path


def inventory(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("proof must be a real directory")
    rows = []
    def raise_walk_error(error):
        raise error
    for current, dirs, files in os.walk(root, followlinks=False, onerror=raise_walk_error):
        path = Path(current)
        for name in dirs:
            if (path / name).is_symlink():
                raise ValueError("symlink evidence directory")
        for name in files:
            item = path / name
            raw = read_regular(item, LIMIT, "Kind proof member")
            rows.append({"path": item.relative_to(root).as_posix(),
                         "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
            if len(rows) > 256:
                raise ValueError("too many proof files")
    if not rows:
        raise ValueError("empty proof inventory")
    return sorted(rows, key=lambda row: row["path"])


def capture(case, sha, tree, out):
    source = revision(sha, tree)
    env = preflight(case)
    out = fresh_dir(out)
    cluster, variable, script = CASES[case]
    # The generated kubeconfig is never included in the proof or receipt.
    with tempfile.TemporaryDirectory(prefix="sre-kind-local-") as work:
        config = str(Path(work) / "kubeconfig")
        env.update({"KUBECONFIG": config, variable: str(out / "proof"), "TMPDIR": work})
        # If creation fails or times out, ownership is uncertain. Do not delete.
        invoke(["kind", "create", "cluster", "--name", cluster, "--kubeconfig", config,
                "--wait", "180s"], env=env, timeout=600, log=out / "create.log")
        try:
            invoke(["bash", script], env=env, timeout=1800, log=out / "capture.log")
        finally:
            # Delete only the cluster successfully created by this invocation.
            invoke(["kind", "delete", "cluster", "--name", cluster], env=env,
                   timeout=180, log=out / "delete.log")
    if revision(sha, tree) != source:
        raise ValueError("source changed during capture")
    report = {"schema_version": CAPTURE_SCHEMA, "case": case, "source": source,
              "status": "CAPTURED", "artifacts": inventory(out / "proof"),
              "hosted_ci_verified": False, "source_authenticated": False,
              "production_eligible": False}
    publish_report(out / "capture.json", report)
    return report


def matching_bytes(left, right):
    if read_regular(left, LIMIT, "review output") != read_regular(right, LIMIT, "frozen output"):
        raise ValueError(f"independent replay disagrees with {right.name}")


def review(case, sha, tree, input_dir, pin, out):
    source = revision(sha, tree)
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("expected independently recorded capture receipt SHA-256")
    raw = read_regular(input_dir / "capture.json", LIMIT, "capture receipt")
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("capture receipt pin mismatch")
    proof = input_dir / "proof"
    before = inventory(proof)
    expected = {"schema_version": CAPTURE_SCHEMA, "case": case, "source": source,
                "status": "CAPTURED", "artifacts": before, "hosted_ci_verified": False,
                "source_authenticated": False, "production_eligible": False}
    if raw != (json.dumps(expected, indent=2, sort_keys=True) + "\n").encode("utf-8"):
        raise ValueError("capture receipt does not match proof inventory or source")
    if out.resolve().is_relative_to(input_dir.resolve()):
        raise ValueError("review output must be outside frozen capture directory")
    out = fresh_dir(out)
    env = clean_environment()
    def run(argv, **kwargs):
        return invoke(argv, env=env, **kwargs)
    native = out / "sre-agent"
    run(["go", "build", "-buildvcs=true", "-o", str(native), "./cmd/sre-agent"], timeout=600,
        log=out / "go-build.log")
    metadata = run(["go", "version", "-m", str(native)])
    settings = {line.strip().removeprefix("build\t") for line in metadata.splitlines()
                if line.strip().startswith("build\t")}
    if f"vcs.revision={sha}" not in settings or "vcs.modified=false" not in settings:
        raise ValueError("independent native CLI lacks exact clean VCS metadata")
    if case == "endpoint":
        base = "demo/go-endpoint/"
        run([sys.executable, base + "incident_manifest.py", "verify", str(proof)])
        run([sys.executable, base + "readiness_witness.py", "verify", str(proof / "readiness")])
        wheel = out / "wheel"
        wheel.mkdir()
        run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-index", "--no-build-isolation",
                "--wheel-dir", str(wheel), "."], timeout=180, log=out / "wheel.log")
        wheels = list(wheel.glob("*.whl"))
        if len(wheels) != 1:
            raise ValueError("expected one independently built wheel")
        venv = out / "venv"
        run([sys.executable, "-m", "venv", str(venv)], timeout=120, log=out / "venv.log")
        run([str(venv / "bin/python"), "-m", "pip", "install", "--no-deps", "--no-index", str(wheels[0])],
               timeout=120, log=out / "install.log")
        event_review = out / "endpoint-event-review.json"
        run([sys.executable, base + "event_witness.py", "review",
                "--parent", str(proof / "readiness"), "--event-proof", str(proof / "readiness-events"),
                "--native-cli", str(native)], log=event_review)
        matching_bytes(event_review, proof / "readiness-events/receipt.json")
        run([sys.executable, base + "render_lab_rca.py", "--proof", str(proof),
                "--out", str(out / "rca"), "--cli", str(venv / "bin/agentic-aiops"),
                "--native-cli", str(native), "--recheck-oracle"], timeout=120, log=out / "rca.log")
    else:
        # Rebuild the test-admin episode from original source inputs, not the
        # already serialized episode; replay both observer logs and verdict.
        with tempfile.TemporaryDirectory(prefix="sre-dns-review-") as work:
            work = Path(work)
            for name in ("admin-service.json", "admin-dns-good-pod.json", "admin-dns-bad-pod.json",
                         "admin-dns-good.log", "admin-dns-bad.log"):
                (work / name).write_bytes(read_regular(proof / name, LIMIT, "DNS witness"))
            run([sys.executable, "demo/go-dns/build_episode.py", "--directory", str(work)])
            matching_bytes(work / "episode.json", proof / "episode.json")
        for label, filename in (("healthy", "observer-dns-good.log"), ("broken", "observer-dns-bad.log")):
            target = out / f"{label}-observation.json"
            run([str(native), "diagnose-dns", "--probe", str(proof / filename), "--out", str(target)])
            matching_bytes(target, proof / target.name)
        evaluation = out / "evaluation.json"
        run([str(native), "evaluate-dns", "--episode", str(proof / "episode.json"),
                "--healthy", str(out / "healthy-observation.json"),
                "--broken", str(out / "broken-observation.json"), "--out", str(evaluation)])
        matching_bytes(evaluation, proof / evaluation.name)
        result = json.loads(evaluation.read_bytes())
        if (result.get("verdict") != "MATCHED_ISOLATED_DNS_FAULT"
                or result.get("good_classification") != "HEALTHY_NAME_AND_IP"
                or result.get("bad_classification") not in {
                    "DNS_TIMEOUT_WITH_IP_REACHABLE", "DNS_CONNECTION_REFUSED_WITH_IP_REACHABLE"}
                or result.get("production_causality_verified") is not False):
            raise ValueError("DNS replay did not match the current typed isolated lab fault")
        for name in ("admin-dns-good.log", "admin-dns-bad.log",
                     "observer-dns-good.log", "observer-dns-bad.log"):
            probe = json.loads(read_regular(proof / name, LIMIT, "DNS retry witness"))
            attempts = probe.get("direct_http_attempts", [])
            errors = probe.get("direct_http_errors", [])
            if (not 1 <= len(attempts) <= 8 or attempts[-1] != 200
                    or probe.get("direct_http_status") != 200 or len(errors) != len(attempts)):
                raise ValueError("missing or contradictory direct-IP retry witness")
    if inventory(proof) != before or read_regular(input_dir / "capture.json", LIMIT, "capture receipt") != raw:
        raise ValueError("source proof changed during review")
    revision(sha, tree)
    report = {"schema_version": "sre.local-kind-review/v1", "case": case, "source": source,
              "capture_sha256": pin, "status": "LOCALLY_REPLAYED",
              "hosted_ci_verified": False, "source_authenticated": False,
              "production_eligible": False}
    publish_report(out / "review.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "capture", "review"))
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--expected-sha", required=True)
    parser.add_argument("--expected-tree", required=True)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--receipt-sha256")
    args = parser.parse_args()
    try:
        if args.mode == "check":
            if args.out or args.input or args.receipt_sha256:
                raise ValueError("check is read-only and accepts no output/input")
            source = revision(args.expected_sha, args.expected_tree)
            preflight(args.case)
            report = {"status": "READY_TO_ATTEMPT", "case": args.case, "source": source,
                      "hosted_ci_verified": False, "production_eligible": False}
        elif args.mode == "capture":
            if not args.out or args.input or args.receipt_sha256:
                raise ValueError("capture requires --out only")
            report = capture(args.case, args.expected_sha, args.expected_tree, args.out)
        else:
            if not args.out or not args.input or not args.receipt_sha256:
                raise ValueError("review requires --input, --receipt-sha256 and --out")
            report = review(args.case, args.expected_sha, args.expected_tree,
                            args.input.resolve(strict=True), args.receipt_sha256, args.out)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        print(json.dumps({"status": "HOLD", "case": args.case, "reason": str(exc),
                          "hosted_ci_verified": False, "production_eligible": False}), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
