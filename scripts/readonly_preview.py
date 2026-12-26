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
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

WHEEL = "wheel/agentic_aiops-0.1.0-py3-none-any.whl"
NATIVE = "bin/sre-agent"
FILES_V1 = {
    NATIVE: 0o755, WHEEL: 0o644, "LICENSE": 0o644, "README.md": 0o644,
    "scripts/verify_installed_evaluation.py": 0o644,
    "scripts/verify_installed_endpoint.py": 0o644,
    "scripts/verify_replay_endpoint_rca.py": 0o644,
    "cmd/sre-agent/testdata/synthetic-endpoint-replay/scale-zero.json": 0o644,
    "cmd/sre-agent/testdata/synthetic-endpoint-replay/readiness.json": 0o644,
    "benchmarks/scenarios/checkout-latency.json": 0o644,
}
# v2 preserves the original offline Endpoint demo and installs the existing
# one-shot alert workflow; no cluster credentials or recorded raw live data.
ALERT_ENTRYPOINTS_V2 = (
    "alert_webhook.py", "alert_worker.py", "alert_status.py",
    "alert_resolution.py", "alert_resolution_journal.py", "verify_alert_rca.py",
    "render_alert_topology_report.py",
)
ALERT_MODULES = (
    "alert_episode_index.py", "alert_change_timeline.py", "alert_event_evidence.py",
    "verify_alert_delivery.py", "verify_real_producer_proof.py",
    "verify_alert_ownership_proof.py", "verify_alert_service_proof.py",
    "verify_alert_episode_proof.py",
)
ALERT_RBAC = (
    "sre-agent-readonly-rbac.yaml", "sre-agent-ownership-rbac.yaml",
    "sre-agent-service-topology-rbac.yaml",
)
ALERT_DOCS = (
    "alert-webhook-preview.md", "alert-worker-preview.md", "alert-status-preview.md",
    "alert-resolution-preview.md", "alert-resolution-journal-preview.md",
    "alert-resolution-webhook-preview.md", "go-change-timeline.md",
)
FILES_V2 = {
    **FILES_V1,
    **{"demo/go-observe/" + name: 0o644 for name in (*ALERT_ENTRYPOINTS_V2, *ALERT_MODULES, *ALERT_RBAC)},
    **{"docs/" + name: 0o644 for name in ALERT_DOCS},
    "demo/go-changes/reader-role.yaml": 0o644,
}
ALERT_ENTRYPOINTS = (*ALERT_ENTRYPOINTS_V2, "render_alert_event_report.py")
FILES_V3 = {**FILES_V2, "demo/go-observe/render_alert_event_report.py": 0o644}
# v4 includes the separately scoped Event reader; historical v3 inventory is immutable.
FILES_V4 = {**FILES_V3, "demo/go-observe/sre-agent-event-rbac.yaml": 0o644}
# v5 independently exercises the installed CCP aggregate and Endpoint context.
FILES = {**FILES_V4, "scripts/verify_installed_ccp_gpu.py": 0o644}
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


def inventory(files):
    if set(files) == set(FILES):
        return FILES, "v5"
    if set(files) == set(FILES_V4):
        return FILES_V4, "v4"
    if set(files) == set(FILES_V3):
        return FILES_V3, "v3"
    if set(files) == set(FILES_V2):
        return FILES_V2, "v2"
    require(set(files) == set(FILES_V1), "unexpected preview inventory")
    return FILES_V1, "v1"


def alert_entrypoints(version):
    require(version in ("v2", "v3", "v4", "v5"), "unsupported alert smoke version")
    return ALERT_ENTRYPOINTS_V2 if version == "v2" else ALERT_ENTRYPOINTS


def manifest_for(commit, tree, files):
    require(SHA.fullmatch(commit) and SHA.fullmatch(tree), "invalid Git identity")
    modes, version = inventory(files)
    require(all(0 < len(raw) <= MAX_FILE for raw in files.values()), "invalid preview file size")
    return {
        "schema_version": "sre.readonly-preview/" + version, "source_commit": commit,
        "source_tree": tree, "platform": "linux-amd64", "python_requires": ">=3.11",
        "synthetic_demo": True, "source_authenticated": False, "root_cause_verified": False,
        "recovery_verified": False, "execution_authorized": False, "production_eligible": False,
        "files": {name: {"sha256": sha256(raw), "size_bytes": len(raw), "mode": modes[name]}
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
    require("manifest.json" in files, "missing archive manifest")
    manifest_raw = files.pop("manifest.json")
    inventory(files)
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
    # Ambient pip target/requirements/find-links/config variables must not
    # redirect a local-wheel installation or add network dependencies.
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("PIP_", "PYTHON"))}
    env.update(PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1", PIP_NO_INDEX="1",
               PIP_CONFIG_FILE=os.devnull, PIP_DISABLE_PIP_VERSION_CHECK="1")
    return env


def run(args, cwd, *, env=None, timeout=180, input=None):
    result = subprocess.run([str(x) for x in args], cwd=cwd, env=env,
                            capture_output=True, timeout=timeout, input=input)
    if result.returncode != 0:
        # Build/test output may contain local paths; avoid forwarding arbitrary
        # stdout from untrusted archive content.
        raise ValueError(f"command failed: {Path(args[0]).name} ({result.returncode})")
    return result.stdout


def alert_smoke(root, work, python, native, env, version):
    scripts = root / "demo/go-observe"
    entrypoints = alert_entrypoints(version)
    for entrypoint in entrypoints:
        run([python, scripts / entrypoint, "--help"], work, env=env)
    # An actual native plan and packaged admission function, with a synthetic
    # alert and no HTTP listener, source collection, or cluster credentials.
    spool, results = work / "spool", work / "results"
    spool.mkdir(mode=0o700)
    results.mkdir(mode=0o700)
    source = """import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from alert_webhook import admit
target = ('preview', 'golden-demo', 'checkout-api')
labels = dict(zip(('cluster', 'namespace', 'deployment'), target))
raw = json.dumps({'status': 'firing', 'groupKey': 'preview-worker',
                  'commonLabels': {**labels, 'alertname': 'PreviewAlert', 'severity': 'sev2'},
                  'commonAnnotations': {'summary': 'synthetic packaged alert'},
                  'alerts': [{'status': 'firing', 'fingerprint': '0123456789abcdef', 'labels': labels}]}).encode()
spool, native = Path(sys.argv[2]), Path(sys.argv[3])
code, first = admit(spool, native, raw, target)
again, second = admit(spool, native, raw, target)
assert code == 202 and again == 200 and first['status'] == 'ACCEPTED' and second['status'] == 'REUSED'
assert first['delivery_sha256'] == second['delivery_sha256']
assert all(item[k] is False for item in (first, second) for k in ('source_authenticated', 'execution_authorized', 'investigation_started'))
print(json.dumps({'delivery_sha256': first['delivery_sha256'], 'admission': first['status'], 'exact_replay': second['status']}))
"""
    admission = json.loads(run([python, "-c", source, scripts, spool, native], work, env=env))
    delivery = spool / ("delivery-" + admission["delivery_sha256"])
    status = json.loads(run([python, scripts / "alert_status.py", "--delivery", delivery,
                             "--results", results], work, env=env))
    require(status["delivery_sha256"] == admission["delivery_sha256"] and status["status"] == "PENDING"
            and all(status[k] is False for k in ("source_authenticated", "root_cause_verified",
                                                "recovery_verified", "retry_authorized", "execution_authorized"))
            and not list(results.iterdir()), "packaged local status smoke rejected")
    return {"entrypoints": list(entrypoints), "admission": admission["admission"],
            "exact_replay": admission["exact_replay"], "local_status": status["status"],
            "source_collection": False, "execution_authorized": False}


def event_smoke(native, work, env):
    # A real replay/verification of a synthetic pinned EventList. No capture,
    # network source or claims of a live Pod.
    raw = canonical({"apiVersion": "v1", "kind": "EventList",
                     "metadata": {"resourceVersion": "123"},
                     "items": [{"metadata": {"uid": "preview-event", "namespace": "golden-demo"},
                                "involvedObject": {"apiVersion": "v1", "kind": "Pod", "namespace": "golden-demo",
                                                   "name": "preview-pod", "uid": "preview-pod-uid"},
                                "type": "Warning", "reason": "Unhealthy", "message": "synthetic private message"}]})
    scope = ["--namespace", "golden-demo", "--pod", "preview-pod", "--uid", "preview-pod-uid",
             "--sha256", sha256(raw)]
    report = run([native, "replay-events", *scope], work, env=env, input=raw)
    body = json.loads(report)
    require(body["events"] == [{"uid": "preview-event", "type": "Warning", "reason": "Unhealthy"}]
            and body["source_authenticated"] is False and body["raw_sha256"] == sha256(raw)
            and b"synthetic private message" not in report, "packaged Event projection mismatch")
    frozen = work / "event-report.json"
    frozen.write_bytes(report)
    verified = run([native, "verify-events-report", *scope, "--report", frozen], work, env=env, input=raw)
    require(verified == b"STRUCTURALLY_LINKED\n", "packaged Event replay rejected")
    return {"status": "STRUCTURALLY_LINKED", "synthetic": True, "source_collection": False,
            "source_authenticated": False, "warning_count": 1}


def extract_files(files, root):
    modes, _ = inventory(files)
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)
        path.chmod(modes[name])


def require_platform():
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "preview requires Linux/amd64")
    require(sys.version_info >= (3, 11), "preview requires Python 3.11 or later")


def install_venv(root, work, venv, env):
    run([sys.executable, "-m", "venv", venv], work, env=env)
    run([venv / "bin/python", "-m", "pip", "install", "--no-index", "--no-deps", root / WHEEL],
        work, env=env)


def smoke_installed(root, work, venv, version, env):
    python = venv / "bin/python"
    cli = venv / "bin/agentic-aiops"
    native = root / NATIVE
    cases = []
    for script in ("verify_installed_evaluation.py", "verify_installed_endpoint.py", "verify_replay_endpoint_rca.py"):
        args = [python, root / "scripts" / script, "--cli", cli]
        if script == "verify_replay_endpoint_rca.py":
            args += ["--native-cli", native]
        receipt = json.loads(run(args, work, env=env))
        require(receipt.get("status") == "PASS" and receipt.get("production_eligible") is False,
                "invalid smoke receipt")
        cases.append(receipt)
    # Independently exercise the real native binary and frozen v1 scenario.
    receipt = json.loads(run([native, "verify-bundle", "--scenario", "--file",
                              root / "benchmarks/scenarios/checkout-latency.json"], work, env=env))
    require(receipt.get("status") == "STRUCTURALLY_VALID", "native bundle smoke rejected")
    result = {"status": "PASS", "synthetic": True, "production_eligible": False,
              "checks": cases, "native_bundle_status": receipt["status"]}
    if version in ("v2", "v3", "v4", "v5"):
        result["alert_worker_smoke"] = alert_smoke(root, work, python, native, env, version)
    if version in ("v4", "v5"):
        result["event_smoke"] = event_smoke(native, work, env)
    if version == "v5":
        gpu = json.loads(run([python, root / "scripts/verify_installed_ccp_gpu.py", "--cli", cli],
                             work, env=env))
        expected_gpu = {"status": "PASS", "synthetic": True, "production_eligible": False,
                        "reference_match": "REPORTED_POD_REFERENCE_MATCH", "matched_pods": 1,
                        "matched_plugin_references": 1, "matched_claim_references": 1,
                        "baseline_rca_unchanged": True, "negative_cases": 3,
                        "missing_identity_case": "NO_REPORTED_MATCH", "source_authenticated": False,
                        "execution_authorized": False, "physical_gpu_mapping_verified": False}
        require(canonical(gpu) == canonical(expected_gpu), "invalid installed CCP GPU smoke receipt")
        result["ccp_gpu_smoke"] = gpu
    return result


def smoke(files):
    _, version = inventory(files)
    require_platform()
    with tempfile.TemporaryDirectory(prefix="sre-preview-smoke-") as temp:
        work = Path(temp)
        root = work / "package"
        root.mkdir(mode=0o700)
        extract_files(files, root)
        env = clean_env()
        venv = work / "venv"
        install_venv(root, work, venv, env)
        return smoke_installed(root, work, venv, version, env)


def install(archive, pin, commit, tree, destination):
    # Verify the same opened archive bytes before creating or executing anything.
    require_platform()
    require(SHA.fullmatch(tree), "invalid independent source tree pin")
    manifest, files = verify_archive(read_regular(archive, MAX_ARCHIVE), pin, commit)
    require(manifest["source_tree"] == tree, "source tree mismatch")
    _, version = inventory(files)
    destination = destination.absolute()
    require(not destination.exists() and not destination.is_symlink(), "new installation directory required")
    root = destination.parent.resolve(strict=True) / destination.name
    # The final path is used from the outset because venv console scripts embed
    # their interpreter path. Never move an already created virtual environment.
    root.mkdir(mode=0o700)
    identity = root.lstat()
    complete = False
    try:
        extract_files(files, root)
        with (root / "manifest.json").open("xb") as stream:
            stream.write(canonical(manifest))
        env = clean_env()
        venv = root / ".venv"
        with tempfile.TemporaryDirectory(prefix="sre-preview-install-") as temp:
            work = Path(temp)
            install_venv(root, work, venv, env)
            result = smoke_installed(root, work, venv, version, env)
        require(result.get("status") == "PASS" and result.get("production_eligible") is False,
                "installation smoke rejected")
        for name, raw in files.items():
            require(read_regular(root / name, MAX_FILE) == raw, "installed archive member changed")
        require(read_regular(root / "manifest.json", MAX_MANIFEST) == canonical(manifest),
                "installed manifest changed")
        receipt = {"schema_version": "sre.readonly-preview-install/v1", "status": "INSTALLED",
                   "archive_schema_version": manifest["schema_version"], "source_commit": commit,
                   "source_tree": tree, "archive_sha256": pin, "native_cli": NATIVE,
                   "python_cli": ".venv/bin/agentic-aiops", "synthetic": True,
                   "production_eligible": False, "source_authenticated": False,
                   "root_cause_verified": False, "recovery_verified": False,
                   "execution_authorized": False, "smoke": result}
        # The receipt is the completion marker; never publish it on a failure.
        with (root / "installation.json").open("xb") as stream:
            stream.write(canonical(receipt))
        complete = True
        return receipt
    finally:
        if not complete:
            # Only clean the newly created private directory, not an existing
            # target or a replacement/symlink introduced during installation.
            try:
                current = root.lstat()
            except FileNotFoundError:
                pass
            else:
                if stat.S_ISDIR(current.st_mode) and (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino):
                    shutil.rmtree(root)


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
        receipt = {"schema_version": "sre.readonly-preview-smoke/" + inventory(files)[1], "source_commit": commit,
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
    installer = sub.add_parser("install", help="verify, install and self-test in a new private directory")
    installer.add_argument("--archive", type=Path, required=True)
    installer.add_argument("--sha256", required=True)
    installer.add_argument("--expected-sha", required=True)
    installer.add_argument("--expected-tree", required=True)
    installer.add_argument("--dest", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "build":
            receipt = build(args.repo, args.expected_sha, args.out)
        elif args.command == "install":
            receipt = install(args.archive, args.sha256, args.expected_sha, args.expected_tree, args.dest)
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
