#!/usr/bin/env python3
"""Smoke-check an operator-selected Endpoint CLI outside the source tree.

This checks behavior, not the origin or installation method of the executable.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import stat
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


class SmokeCheckError(ValueError):
    """A failed assertion with a fixed, safe operator-facing message."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeCheckError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("nonfinite JSON constant")


def read_json(raw):
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)


def canonical_json(value):
    # Python dict equality conflates bool, int and float. Compare their
    # serialized JSON types instead, independent of object key order.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def verify(cli: Path, *, env=None) -> dict:
    env = os.environ.copy() if env is None else dict(env)
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    env.update(PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")
    with TemporaryDirectory(prefix="endpoint-cli-smoke-") as work:
        def command(*args, text=True):
            return subprocess.run([str(cli), *args], cwd=work,
                                  env=env, capture_output=True, text=text, timeout=15)

        def run(*args):
            return command("demo-endpoint", *args)

        cases = (
            ("scale-zero", "template_candidate", "zero_desired_and_available", []),
            ("readiness", "owner_chain", "availability_shortfall", ["reported_not_ready"]),
        )
        scale_output = None
        for case, association, replica_status, pod_statuses in cases:
            result = run("--case", case)
            require(result.returncode == 0 and not result.stderr, f"{case}: command failed")
            demo = read_json(result.stdout)
            require(demo["schema_version"] == "endpoint-offline-demo/v1"
                    and demo["synthetic"] is True and demo["case"] == case,
                    f"{case}: wrong demo envelope")
            report = demo["report"]
            require(report["schema_version"] == "rca-report/v1"
                    and report["independently_verified"] is False
                    and report["execution_authorized"] is False,
                    f"{case}: wrong RCA schema or authority flags")
            endpoint = report["endpoint_observation"]
            require(endpoint["reported_classification"] == "NO_READY_ENDPOINTS_OBSERVED"
                    and type(endpoint["reported_ready_endpoints"]) is int
                    and endpoint["reported_ready_endpoints"] == 0
                    and endpoint["source_authenticated"] is False,
                    f"{case}: wrong endpoint observation")
            context = report["topology_context"]
            replica, = context["replica_assessment"]["observations"]
            require(replica["association"] == association and replica["status"] == replica_status,
                    f"{case}: wrong replica assessment")
            require([item["status"] for item in context["readiness_assessment"]["observations"]]
                    == pod_statuses, f"{case}: wrong readiness assessment")
            require(len(report["hypotheses"]) == 3
                    and all(item["supplied_status"] == "unverified" for item in report["hypotheses"]),
                    f"{case}: unexpected hypothesis status")
            plan = report["investigation_plan"]
            require(plan["collection_authorized"] is False and plan["execution_authorized"] is False
                    and len(plan["checks"]) == 3
                    and all(item["status"] == "pending_evidence" for item in plan["checks"]),
                    f"{case}: unexpected investigation status")
            exported = command("demo-endpoint", "--case", case, "--format", "fixture", text=False)
            require(exported.returncode == 0 and not exported.stderr, f"{case}: export failed")
            fixture = read_json(exported.stdout)
            require(set(fixture) == {"schema_version", "synthetic", "case", "capture", "topology"}
                    and fixture["schema_version"] == "endpoint-offline-fixture/v1"
                    and fixture["synthetic"] is True and fixture["case"] == case
                    and isinstance(fixture["capture"], dict) and isinstance(fixture["topology"], dict),
                    f"{case}: wrong fixture envelope")
            path = Path(work) / "fixture.json"
            with path.open("xb") as stream:
                stream.write(exported.stdout)
            replayed = command("render-endpoint-fixture", str(path))
            require(replayed.returncode == 0 and not replayed.stderr, f"{case}: replay failed")
            replay = read_json(replayed.stdout)
            require(replay.pop("fixture_sha256") == hashlib.sha256(exported.stdout).hexdigest()
                    and canonical_json(replay) == canonical_json(demo), f"{case}: replay does not match exported bytes and demo")
            require(path.read_bytes() == exported.stdout, f"{case}: replay changed the fixture")
            path.unlink()
            fixture["synthetic"] = False
            with path.open("x", encoding="utf-8") as stream:
                json.dump(fixture, stream)
            rejected = command("render-endpoint-fixture", str(path))
            require(rejected.returncode == 2 and not rejected.stdout, f"{case}: invalid fixture accepted")
            path.unlink()
            if case == "scale-zero":
                scale_output = result.stdout
        default = run()
        require(default.returncode == 0 and not default.stderr and default.stdout == scale_output,
                "default case is not deterministic")
        invalid = run("--case", "unknown")
        require(invalid.returncode == 2 and not invalid.stdout, "invalid case did not fail closed")
        require(not list(Path(work).iterdir()), "CLI left files in its working directory")
    return {"schema_version": "endpoint-cli-smoke/v1", "status": "PASS",
            "cases": [case[0] for case in cases], "production_eligible": False}


ROOT = Path(__file__).resolve().parents[1]
SHA = re.compile(r"[0-9a-f]{40}")
PINS = {
    "scale-zero": "8749ea02f020a91ed3244718d89edf9a9b10af6fb64b5accae7c7b735092d3e4",
    "readiness": "bf5850052cdf08d6c91a1f14b0d4c7c90bd4135338cacff9785845a4286078f0",
}


def source_env(home):
    # Only public dependency downloads may use the existing network transport.
    # Do not inherit application credentials, Git/Python overrides or pip config.
    allowed = ("PATH", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy",
               "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR",
               "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GOCACHE", "GOMODCACHE")
    env = {key: os.environ[key] for key in allowed if key in os.environ}
    env.update(HOME=str(home), GIT_TERMINAL_PROMPT="0", GOTOOLCHAIN="local",
               GOWORK="off", GOENV="off", GOFLAGS="", CGO_ENABLED="0",
               GOOS="linux", GOARCH="amd64", PIP_CONFIG_FILE=os.devnull,
               PIP_DISABLE_PIP_VERSION_CHECK="1", PYTHONNOUSERSITE="1",
               PYTHONDONTWRITEBYTECODE="1")
    return env


def source_command(args, cwd, env, code, timeout=120):
    try:
        result = subprocess.run([str(x) for x in args], cwd=cwd, env=env,
                                capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SmokeCheckError(code) from exc
    require(result.returncode == 0, code)
    return result.stdout


def source_identity(source, env):
    require(SHA.fullmatch(source) is not None, "SOURCE_PIN_INVALID")
    def git(*args):
        return source_command(["git", *args], ROOT, env, "SOURCE_GIT_FAILED")
    require(os.fsdecode(git("rev-parse", "--show-toplevel").rstrip(b"\n")) == str(ROOT),
            "SOURCE_CHECKOUT_REQUIRED")
    require(git("rev-parse", "HEAD").strip() == source.encode(), "SOURCE_PIN_MISMATCH")
    require(not git("status", "--porcelain", "--untracked-files=all", "--ignored=matching"),
            "SOURCE_NOT_CLEAN")
    tree = git("rev-parse", "HEAD^{tree}").strip().decode("ascii")
    require(SHA.fullmatch(tree) is not None, "SOURCE_TREE_INVALID")
    # Verify actual tracked input bytes too, not just Git status (which can
    # overlook skip-worktree/assume-unchanged flags or content filters).
    files = [x for x in git("ls-tree", "-rz", "--full-tree", "HEAD").split(b"\0") if x]
    for entry in files:
        meta, name = entry.split(b"\t", 1)
        mode, kind, pin = meta.split(b" ")
        path = ROOT / os.fsdecode(name)
        require(mode in (b"100644", b"100755") and kind == b"blob"
                and path.resolve() == path and ROOT in path.parents
                and stat.S_ISREG(path.lstat().st_mode) and path.stat().st_size <= 16 * 1024 * 1024,
                "SOURCE_INPUT_INVALID")
        raw = path.read_bytes()
        digest = hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        require(digest.encode() == pin, "SOURCE_BLOB_MISMATCH")
    return tree, len(files)


def file_sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def retain_path(path):
    path = path.absolute()
    require(path.parent.is_dir() and path.parent.resolve() == path.parent
            and path.parent.stat().st_uid == os.getuid()
            and not path.parent.stat().st_mode & 0o022
            and path != ROOT and ROOT not in path.parents, "INSTALL_PARENT_INVALID")
    require(not path.exists() and not path.is_symlink(), "INSTALL_EXISTS")
    return path


def native_smoke(native, work, env):
    scenario = ROOT / "benchmarks/scenarios/checkout-latency.json"
    verified = read_json(source_command([native, "verify-bundle", "--scenario", "--file", scenario],
                                        work, env, "NATIVE_BUNDLE_FAILED"))
    require(verified.get("status") == "STRUCTURALLY_VALID", "NATIVE_BUNDLE_INVALID")
    cases = []
    for case, pin in PINS.items():
        capture = ROOT / "cmd/sre-agent/testdata/synthetic-endpoint-replay" / (case + ".json")
        require(file_sha(capture) == pin, "FIXTURE_PIN_MISMATCH")
        args = [str(native), "replay-service-endpoints", "--capture", str(capture),
                "--namespace", "demo", "--service", "checkout", "--uid", "demo-service",
                "--expected-target-port", "8080", "--expected-selector", "app=checkout", "--sha256"]
        raw = source_command(args + [pin], work, env, "NATIVE_REPLAY_FAILED")
        receipt = read_json(raw)
        require(receipt.get("schema_version") == "sre.service-endpoints-replay/v1"
                and receipt.get("status") == "REPLAYED" and receipt.get("archive_sha256") == pin
                and receipt.get("classification") == "NO_READY_ENDPOINTS_OBSERVED"
                and type(receipt.get("ready_endpoints")) is int and receipt["ready_endpoints"] == 0
                and all(receipt.get(key) is False for key in
                        ("source_authenticated", "causality_verified", "execution_authorized")),
                "NATIVE_REPLAY_INVALID")
        wrong = subprocess.run(args + ["0"*64], cwd=work, env=env, capture_output=True, timeout=20)
        require(wrong.returncode == 3 and not wrong.stdout, "NATIVE_WRONG_PIN_ACCEPTED")
        require(file_sha(capture) == pin, "FIXTURE_PIN_MISMATCH")
        cases.append({"case": case, "receipt": receipt,
                      "receipt_sha256": hashlib.sha256(raw).hexdigest(), "wrong_pin_rejected": True})
    return {"bundle_status": verified["status"], "replays": cases}


def source_preview(source, retain=None):
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "SOURCE_PLATFORM_UNSUPPORTED")
    require(sys.version_info[:2] == (3, 12), "SOURCE_PYTHON_312_REQUIRED")
    with TemporaryDirectory(prefix="sre-source-first-run-") as tmp:
        work = Path(tmp)
        home = work / "home"
        home.mkdir(mode=0o700)
        env = source_env(home)
        tree, count = source_identity(source, env)
        if retain is not None:
            output = retain_path(retain)
        else:
            output = work / "installed"
        require(source_command(["go", "env", "GOVERSION"], ROOT, env,
                               "SOURCE_GO_REQUIRED").strip() == b"go1.27.5",
                "SOURCE_GO_1275_REQUIRED")
        output.mkdir(mode=0o700)
        wheel_dir = output / "wheel"
        wheel_dir.mkdir(mode=0o700)
        builder = work / "builder"
        source_command([sys.executable, "-m", "venv", builder], work, env, "VENV_CREATE_FAILED")
        python = builder / "bin/python"
        # Existing documented pinned build backend; no global install.
        source_command([python, "-m", "pip", "install", "hatchling==1.29.0"],
                       work, env, "BUILD_DEPENDENCIES_FAILED")
        epoch = source_command(["git", "show", "-s", "--format=%ct", "HEAD"],
                               ROOT, env, "SOURCE_TIMESTAMP_FAILED").strip().decode("ascii")
        require(epoch.isdecimal(), "SOURCE_TIMESTAMP_INVALID")
        offline = {**env, "PIP_NO_INDEX": "1", "SOURCE_DATE_EPOCH": epoch}
        source_command([python, "-m", "pip", "wheel", "--no-build-isolation", "--no-deps",
                        ROOT, "-w", wheel_dir], work, offline, "WHEEL_BUILD_FAILED")
        wheel = wheel_dir / "agentic_aiops-0.1.0-py3-none-any.whl"
        require(list(wheel_dir.iterdir()) == [wheel] and wheel.is_file(), "WHEEL_LAYOUT_INVALID")
        native = output / "sre-agent"
        source_command(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=true",
                        "-o", native, "./cmd/sre-agent"], ROOT, env, "NATIVE_BUILD_FAILED")
        metadata = source_command(["go", "version", "-m", native], work, env, "NATIVE_VERSION_FAILED")
        require(all(metadata.splitlines().count(b"\tbuild\t"+field) == 1 for field in
                    (b"vcs.revision="+source.encode(), b"vcs.modified=false", b"CGO_ENABLED=0")),
                "NATIVE_SOURCE_MISMATCH")
        require(source_identity(source, env) == (tree, count), "SOURCE_CHANGED")
        # Install the wheel independently, without the build dependencies or
        # network. Verification occurs outside the checkout without credentials.
        venv = output / ".venv"
        source_command([sys.executable, "-m", "venv", venv], work, offline, "VENV_CREATE_FAILED")
        source_command([venv / "bin/python", "-m", "pip", "install", "--no-index", "--no-deps", wheel],
                       work, offline, "WHEEL_INSTALL_FAILED")
        safe = {"HOME": str(home), "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1"}
        endpoint = verify(venv / "bin/agentic-aiops", env=safe)
        native_result = native_smoke(native, work, safe)
        require(source_identity(source, env) == (tree, count), "SOURCE_CHANGED")
        receipt = {"schema_version": "sre-source-preview/v1", "status": "PASS", "synthetic": True,
                   "source_commit": source, "source_tree": tree, "source_blob_count": count,
                   "wheel_sha256": file_sha(wheel), "native_sha256": file_sha(native),
                   "endpoint": endpoint, "native": native_result,
                   "source_authenticated": False, "root_cause_verified": False,
                   "recovery_verified": False, "execution_authorized": False,
                   "production_eligible": False}
        if retain is not None:
            receipt["installation"] = str(output)
        return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--cli", type=Path, help="absolute path to a trusted CLI executable")
    mode.add_argument("--source", action="store_true", help="build and verify a trusted clean source")
    parser.add_argument("--expect-source", help="independent full Git SHA; source mode only")
    parser.add_argument("--retain-dir", type=Path, help="new private installation path; source mode only")
    args = parser.parse_args()
    if args.source and not args.expect_source:
        parser.error("--source requires --expect-source")
    if args.cli and (args.expect_source or args.retain_dir):
        parser.error("--expect-source and --retain-dir require --source")
    try:
        if args.source:
            result = source_preview(args.expect_source, args.retain_dir)
        else:
            require(args.cli.is_absolute(), "--cli must be an absolute path")
            result = verify(args.cli)
    except SmokeCheckError as exc:
        if args.source:
            print(json.dumps({"schema_version": "sre-source-preview/v1", "status": "BLOCKED",
                              "code": str(exc), "production_eligible": False,
                              "execution_authorized": False}))
        else:
            print(f"endpoint CLI smoke failed: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired, RecursionError) as exc:
        if args.source:
            print(json.dumps({"schema_version": "sre-source-preview/v1", "status": "BLOCKED",
                              "code": "SOURCE_LOCAL_VERIFICATION_FAILED", "production_eligible": False,
                              "execution_authorized": False}))
        else:
            print(f"endpoint CLI smoke failed ({type(exc).__name__})", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
