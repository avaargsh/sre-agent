#!/usr/bin/env python3
"""Build or verify a bounded, exact-commit SRE Agent read-only preview.

The archive's independent SHA-256 pin is a content identity, not an issuer
signature. Synthetic smoke checks never establish production eligibility.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

WHEEL = "wheel/agentic_aiops-0.1.0-py3-none-any.whl"
NATIVE = "bin/sre-agent"
FILES = {
    NATIVE: 0o755, WHEEL: 0o644, "LICENSE": 0o644, "README.md": 0o644,
    "scripts/verify_installed_evaluation.py": 0o644,
    "scripts/verify_installed_endpoint.py": 0o644,
    "scripts/verify_replay_endpoint_rca.py": 0o644,
    "cmd/sre-agent/testdata/synthetic-endpoint-replay/scale-zero.json": 0o644,
    "cmd/sre-agent/testdata/synthetic-endpoint-replay/readiness.json": 0o644,
    "benchmarks/scenarios/checkout-latency.json": 0o644,
}
MAX_ARCHIVE = 24 << 20
MAX_EXPANDED = 32 << 20
MAX_FILE = 16 << 20
MAX_MANIFEST = 16 << 10
SHA = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def read_regular(path, limit):
    # Read/hash the same opened inode, never follow a final symlink or block on
    # a pipe. Parent directories are operator-owned.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "invalid input type or size")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            raw = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
        require(len(raw) == info.st_size and
                (info.st_size, info.st_mtime_ns, info.st_ctime_ns) ==
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns), "input changed during read")
        return raw
    finally:
        if fd >= 0:
            os.close(fd)


def manifest_for(commit, tree, files):
    require(SHA.fullmatch(commit) and SHA.fullmatch(tree), "invalid Git identity")
    require(set(files) == set(FILES), "unexpected preview inventory")
    require(all(0 < len(raw) <= MAX_FILE for raw in files.values()), "invalid preview file size")
    return {
        "schema_version": "sre.readonly-preview/v1", "source_commit": commit,
        "source_tree": tree, "platform": "linux-amd64", "python_requires": ">=3.11",
        "synthetic_demo": True, "source_authenticated": False, "root_cause_verified": False,
        "recovery_verified": False, "execution_authorized": False, "production_eligible": False,
        "files": {name: {"sha256": sha256(raw), "size_bytes": len(raw), "mode": FILES[name]}
                  for name, raw in files.items()},
    }


def make_archive(commit, tree, files):
    complete = {**files, "manifest.json": canonical(manifest_for(commit, tree, files))}
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", filename="", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, raw in sorted(complete.items()):
                member = tarfile.TarInfo(name)
                member.size, member.mode = len(raw), FILES.get(name, 0o644)
                archive.addfile(member, io.BytesIO(raw))
    raw = buffer.getvalue()
    require(len(raw) <= MAX_ARCHIVE, "archive exceeds limit")
    return raw


def verify_archive(raw, pin, expected_commit):
    require(DIGEST.fullmatch(pin) and SHA.fullmatch(expected_commit), "invalid independent pin")
    require(0 < len(raw) <= MAX_ARCHIVE and sha256(raw) == pin, "archive SHA-256 mismatch")
    # Bound decompression before tar parsing, then extract only allowlisted
    # regular files ourselves; no reliance on tar.extractall semantics.
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as compressed:
        expanded = compressed.read(MAX_EXPANDED + 1)
    require(len(expanded) <= MAX_EXPANDED, "expanded archive exceeds limit")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
        for member in archive:
            name = member.name
            require((name in FILES or name == "manifest.json") and name not in files,
                    "unexpected or duplicate archive path")
            max_size = MAX_MANIFEST if name == "manifest.json" else MAX_FILE
            require(member.isfile() and member.type == tarfile.REGTYPE and not member.pax_headers
                    and member.mode == FILES.get(name, 0o644) and 0 < member.size <= max_size,
                    "invalid archive member type, mode or size")
            stream = archive.extractfile(member)
            require(stream is not None, "missing archive member data")
            with stream:
                data = stream.read(max_size + 1)
            require(len(data) == member.size, "archive member size mismatch")
            files[name] = data
    require(set(files) == set(FILES) | {"manifest.json"}, "incomplete archive inventory")
    manifest_raw = files.pop("manifest.json")
    manifest = json.loads(manifest_raw)
    require(type(manifest) is dict and manifest.get("source_commit") == expected_commit,
            "source commit mismatch")
    tree = manifest.get("source_tree")
    require(type(tree) is str and SHA.fullmatch(tree), "invalid source tree")
    # Canonical byte equality rejects duplicate keys, unexpected fields,
    # bool/int confusion, authority claims and digest mismatches.
    expected = manifest_for(expected_commit, tree, files)
    require(manifest_raw == canonical(expected), "manifest or member digest mismatch")
    return expected, files


def clean_env():
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    env.update(PYTHONNOUSERSITE="1", PIP_NO_INDEX="1", PIP_CONFIG_FILE=os.devnull,
               PIP_DISABLE_PIP_VERSION_CHECK="1")
    return env


def run(args, cwd, *, env=None, timeout=180):
    result = subprocess.run([str(x) for x in args], cwd=cwd, env=env,
                            capture_output=True, timeout=timeout)
    if result.returncode != 0:
        # Build/test output may contain local paths; avoid forwarding arbitrary
        # stdout from untrusted archive content.
        raise ValueError(f"command failed: {Path(args[0]).name} ({result.returncode})")
    return result.stdout


def smoke(files):
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "smoke requires Linux/amd64")
    with tempfile.TemporaryDirectory(prefix="sre-preview-smoke-") as temp:
        work = Path(temp)
        root = work / "package"
        root.mkdir(mode=0o700)
        for name, data in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
            path.chmod(FILES[name])
        env = clean_env()
        venv = work / "venv"
        run([sys.executable, "-m", "venv", venv], work, env=env)
        python = venv / "bin/python"
        cli = venv / "bin/agentic-aiops"
        native = root / NATIVE
        run([python, "-m", "pip", "install", "--no-index", "--no-deps", root / WHEEL], work, env=env)
        cases = []
        for script in ("verify_installed_evaluation.py", "verify_installed_endpoint.py", "verify_replay_endpoint_rca.py"):
            args = [python, root / "scripts" / script, "--cli", cli]
            if script == "verify_replay_endpoint_rca.py":
                args += ["--native-cli", native]
            receipt = json.loads(run(args, work, env=env))
            require(receipt.get("status") == "PASS" and receipt.get("production_eligible") is False,
                    "invalid smoke receipt")
            cases.append(receipt)
        # The native binary and frozen v1 scenario are usable independently
        # of Go tooling, model servers or a Kubernetes cluster.
        receipt = json.loads(run([native, "verify-bundle", "--scenario", "--file",
                                  root / "benchmarks/scenarios/checkout-latency.json"], work, env=env))
        require(receipt.get("status") == "STRUCTURALLY_VALID", "native bundle smoke rejected")
        return {"status": "PASS", "synthetic": True, "production_eligible": False,
                "checks": cases, "native_bundle_status": receipt["status"]}


def git(repo, *args):
    return run(["git", "-C", repo, *args], repo, timeout=30).decode().strip()


def exact(repo, commit):
    require(SHA.fullmatch(commit) and git(repo, "rev-parse", "HEAD") == commit, "HEAD mismatch")
    entries = git(repo, "ls-files", "-v", "-z").split("\0")
    require(not any(e and (e[0].islower() or e[0] == "S") for e in entries), "hidden index entries")
    require(not git(repo, "status", "--porcelain", "--untracked-files=normal"), "source tree not clean")
    return git(repo, "rev-parse", "HEAD^{tree}")


def build(repo, commit, out):
    repo, out = repo.resolve(), out.absolute()
    require(not out.resolve().is_relative_to(repo) and not out.exists() and not out.is_symlink(),
            "new output directory outside checkout required")
    tree = exact(repo, commit)
    with tempfile.TemporaryDirectory(prefix="sre-preview-build-") as temp:
        work = Path(temp)
        source = work / "source"
        # Clean detached clone excludes ignored/untracked files from both the
        # Go build and the Python build backend; retain Git VCS metadata.
        run(["git", "clone", "--no-hardlinks", "--no-checkout", repo, source], work)
        git(source, "switch", "--detach", commit)
        require(exact(source, commit) == tree, "clone tree mismatch")
        native = work / "sre-agent"
        env = clean_env()
        env.update(GOOS="linux", GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="0",
                   GOWORK="off", GOFLAGS="-mod=readonly")
        run(["go", "build", "-trimpath", "-buildvcs=true", "-o", native, "./cmd/sre-agent"],
            source, env=env, timeout=300)
        info = run(["go", "version", "-m", native], source, env=env).decode()
        settings = dict(line.strip().removeprefix("build\t").split("=", 1)
                        for line in info.splitlines() if line.strip().startswith("build\t") and "=" in line)
        require(all(settings.get(k) == v for k, v in {"GOOS": "linux", "GOARCH": "amd64",
                    "GOAMD64": "v1", "CGO_ENABLED": "0", "vcs.revision": commit,
                    "vcs.modified": "false"}.items()), "native build metadata mismatch")
        wheel_dir = work / "wheel"
        wheel_dir.mkdir()
        run([sys.executable, "-c",
             "import hatchling.build,sys; print(hatchling.build.build_wheel(sys.argv[1]))",
             wheel_dir], source, env=env)
        wheel = wheel_dir / Path(WHEEL).name
        require(list(wheel_dir.iterdir()) == [wheel], "unexpected wheel build output")
        files = {}
        for name in FILES:
            path = native if name == NATIVE else wheel if name == WHEEL else source / (
                "docs/readonly-preview.md" if name == "README.md" else name)
            files[name] = read_regular(path, MAX_FILE)
        require(exact(source, commit) == tree and exact(repo, commit) == tree, "source changed during build")
        raw = make_archive(commit, tree, files)
        pin = sha256(raw)
        manifest, extracted = verify_archive(raw, pin, commit)
        result = smoke(extracted)
        require(exact(repo, commit) == tree and exact(source, commit) == tree, "source changed during smoke")
        out.mkdir(mode=0o700)
        name = f"sre-agent-readonly-preview-{commit[:12]}-linux-amd64.tar.gz"
        with (out / name).open("xb") as stream:
            stream.write(raw)
        with (out / f"{name}.sha256").open("x", encoding="ascii") as stream:
            stream.write(f"{pin}  {name}\n")
        receipt = {"schema_version": "sre.readonly-preview-smoke/v1", "source_commit": commit,
                   "source_tree": tree, "archive_sha256": pin, "archive": name, **result}
        with (out / "verification.json").open("xb") as stream:
            stream.write(canonical(receipt))
        return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    creator = sub.add_parser("build")
    creator.add_argument("--repo", type=Path, required=True)
    creator.add_argument("--expected-sha", required=True)
    creator.add_argument("--out", type=Path, required=True)
    verifier = sub.add_parser("verify")
    verifier.add_argument("--archive", type=Path, required=True)
    verifier.add_argument("--sha256", required=True)
    verifier.add_argument("--expected-sha", required=True)
    verifier.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "build":
            receipt = build(args.repo, args.expected_sha, args.out)
        else:
            manifest, files = verify_archive(read_regular(args.archive, MAX_ARCHIVE),
                                             args.sha256, args.expected_sha)
            receipt = {"status": "CONTENT_VERIFIED", "source_commit": manifest["source_commit"],
                       "source_tree": manifest["source_tree"], "archive_sha256": args.sha256,
                       "production_eligible": False}
            if args.smoke:
                receipt.update(smoke(files))
        print(json.dumps(receipt, indent=2))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError,
            EOFError, tarfile.TarError, subprocess.TimeoutExpired) as exc:
        print(f"UNKNOWN: readonly preview rejected: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
