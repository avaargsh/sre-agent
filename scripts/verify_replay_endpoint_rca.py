#!/usr/bin/env python3
"""Real installed-CLI/native-binary smoke on explicitly synthetic archives."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "cmd/sre-agent/testdata/synthetic-endpoint-replay"


def require(check, message):
    if not check:
        raise ValueError(message)


def unique(pairs):
    output = {}
    for key, value in pairs:
        require(key not in output, "duplicate JSON key")
        output[key] = value
    return output


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def verify(cli, native):
    require(cli.is_absolute() and native.is_absolute(), "absolute trusted CLI paths required")
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    env.update(PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")
    with TemporaryDirectory(prefix="endpoint-replay-smoke-") as directory:
        work = Path(directory)
        def run(binary, *args):
            return subprocess.run([str(binary), *args], cwd=work, env=env,
                                  capture_output=True, timeout=20, check=False)
        def command(path, *args, pin=None):
            digest = pin if pin is not None else hashlib.sha256(path.read_bytes()).hexdigest()
            return run(cli, "replay-endpoint-rca", str(path),
                       "--native-cli", str(native), "--sha256", digest, "--namespace", "demo",
                       "--service", "checkout", "--uid", "demo-service", "--expected-target-port",
                       "8080", "--expected-selector", "app=checkout", *args)
        for case, replica_status in (("scale-zero", "zero_desired_and_available"),
                                     ("readiness", "availability_shortfall")):
            capture = FIXTURES / f"{case}.json"
            original = capture.read_bytes()
            digest = hashlib.sha256(original).hexdigest()
            exported = run(cli, "demo-endpoint", "--case", case, "--format", "fixture")
            require(exported.returncode == 0 and not exported.stderr, "synthetic fixture export failed")
            fixture = decode(exported.stdout)
            require(fixture["synthetic"] is True and fixture["case"] == case, "wrong synthetic fixture")
            topology = work / f"{case}-topology.json"
            topology.write_text(json.dumps(fixture["topology"]), encoding="utf-8")
            native_receipt = run(native, "replay-service-endpoints", "--capture", str(capture),
                                 "--sha256", digest, "--namespace", "demo", "--service", "checkout",
                                 "--uid", "demo-service", "--expected-target-port", "8080",
                                 "--expected-selector", "app=checkout")
            require(native_receipt.returncode == 0 and not native_receipt.stderr, "native replay failed")
            result = command(capture, "--format", "json", "--topology-snapshot", str(topology))
            require(result.returncode == 0 and not result.stderr, "installed JSON replay failed")
            report = decode(result.stdout)
            replay = report["native_replay"]
            require(replay["receipt"] == decode(native_receipt.stdout)
                    and replay["receipt_sha256"] == hashlib.sha256(native_receipt.stdout).hexdigest()
                    and replay["observation_recomputed"] is True, "native receipt not bound")
            require(report["endpoint_observation"]["capture_sha256"] == digest
                    and report["independently_verified"] is False
                    and report["execution_authorized"] is False
                    and replay["root_cause_verified"] is False, "RCA authority or pin mismatch")
            require(report["topology_context"]["replica_assessment"]["observations"][0]["status"] == replica_status
                    and report["topology_context"]["independently_verified"] is False
                    and len(report["hypotheses"]) == 3
                    and all(h["supplied_status"] == "unverified" and h["references_resolved"]
                            for h in report["hypotheses"]), "unexpected topology or hypotheses")
            markdown = command(capture, "--topology-snapshot", str(topology))
            require(markdown.returncode == 0 and not markdown.stderr
                    and b"Root cause:** UNKNOWN" in markdown.stdout
                    and replica_status.encode() in markdown.stdout
                    and digest.encode() in markdown.stdout, "printable RCA failed")
            wrong_pin = command(capture, pin="0" * 64)
            require(wrong_pin.returncode == 2 and not wrong_pin.stdout, "bad pin accepted")
            require(capture.read_bytes() == original, "original archive mutated")
        # Correctly re-pin an inconsistent supplied observation. The display
        # renderer can show it, but actual replay must detect the false count.
        forged = decode((FIXTURES / "readiness.json").read_bytes())
        forged["report"]["classification"] = "READY_ENDPOINTS_OBSERVED"
        forged["report"]["ready_endpoints"] = 1
        path = work / "repinned-forged-count.json"
        path.write_text(json.dumps(forged), encoding="utf-8")
        rejected = command(path, "--format", "json")
        require(rejected.returncode == 2 and not rejected.stdout
                and b"UNKNOWN" in rejected.stderr, "repinned false observation accepted")
    return {"schema_version": "endpoint-replay-rca-smoke/v1", "status": "PASS",
            "synthetic": True, "cases": ["scale-zero", "readiness"],
            "authority_granted": False, "production_eligible": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--native-cli", required=True, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.cli, args.native_cli), indent=2))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.TimeoutExpired):
        print("Endpoint replay RCA smoke failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
