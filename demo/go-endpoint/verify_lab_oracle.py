#!/usr/bin/env python3
"""Recheck downloaded Endpoint lab fault/recovery evidence offline, not provenance."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

import check_replay
import incident_manifest
import readiness_witness
import zero_pods
from verify_capture import strict_json, require

PHASES = ("before", "during", "after")
CASES = {
    "control": ("endpoint-control-001", "NO_FAULT", "CORRECT_CONTROL"),
    "no-ready": ("endpoint-fault-001", "NO_READY_ENDPOINTS", "MATCHED_INJECTED_OUTAGE"),
    "readiness": ("endpoint-readiness-001", "NO_READY_ENDPOINTS", "MATCHED_INJECTED_OUTAGE"),
}
MAX_NATIVE_OUTPUT = 128 << 10
BASE_INPUTS = (
    "observer-capture.json", "observer-capture.sha256", "observer-replay.json",
    "observed-service.json", "observed-endpointslices.json", "observed-service-after.json",
    "observer-report.json", "episode.json", "prediction.json", "evaluation.json",
) + tuple(f"{phase}-{suffix}" for phase in PHASES for suffix in
          ("service.json", "endpointslices.json", "probes.txt"))
READINESS_INPUTS = tuple(f"{phase}-{suffix}" for phase in PHASES for suffix in
                         ("deployment.json", "pods.json", "health.txt"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read(path):
    return check_replay.read_bounded(path, incident_manifest.MAX_FILE)


def probe_codes(raw, minimum, maximum):
    require(0 < len(raw) <= maximum * 4 and re.fullmatch(rb"(?:0\n|[1-5][0-9]{2}\n)+", raw) is not None,
            "invalid HTTP probe record")
    codes = [int(n) for n in raw.splitlines()]
    require(minimum <= len(codes) <= maximum, "wrong number of HTTP probes")
    return codes


def snapshot(raw):
    require(0 < len(raw) <= 2 << 20, "invalid raw source size")
    return {"response_sha256": sha(raw), "raw_response_base64": base64.b64encode(raw).decode("ascii")}


def run_native(native, work, *args, limit=MAX_NATIVE_OUTPUT):
    result = subprocess.run([str(native), *map(str, args)], cwd=work,
                            env={"PATH": os.defpath, "LANG": "C.UTF-8"},
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    require(result.returncode == 0 and not result.stderr and 0 < len(result.stdout) <= limit,
            "native offline verification failed")
    return result.stdout


def verify_case(work, native, case):
    episode_id, scenario, verdict = CASES[case]
    capture, pin, replay, prediction = (work / name for name in
        ("observer-capture.json", "observer-capture.sha256", "observer-replay.json", "prediction.json"))
    check_replay.verify(capture, pin, replay, prediction)
    source = strict_json(read(capture).decode("utf-8"))
    report = source["report"]
    # Bind the unpacked observer files to the actual captured bytes, not just
    # the ready endpoint count. The native replay checks the capture semantics.
    for field, filename in (("service_before_raw", "observed-service.json"),
                            ("endpoint_slices_raw", "observed-endpointslices.json"),
                            ("service_after_raw", "observed-service-after.json")):
        require(base64.b64decode(source[field], validate=True) == read(work / filename),
                "observer source differs from captured bytes")
    require(canonical(report) == canonical(strict_json(read(work / "observer-report.json").decode("utf-8"))),
            "observer report differs from capture")
    service = strict_json(read(work / "before-service.json").decode("utf-8"))
    uid = service["metadata"]["uid"]
    require(type(uid) is str and bool(uid) and report["target"] ==
            {"namespace": "golden-demo", "name": "checkout-api", "uid": uid},
            "invalid operator Service identity")
    current = run_native(native, work, "replay-service-endpoints", "--capture", capture, "--sha256",
                         read(pin).decode("ascii").strip(), "--namespace", "golden-demo", "--service", "checkout-api",
                         "--uid", uid, "--expected-target-port", 8080, "--expected-selector", "app=checkout-api")
    require(current == read(replay), "replayed receipt changed")
    expected = {"schema_version": "sre.endpoint-oracle/v1", "episode_id": episode_id, "scenario": scenario,
                "namespace": "golden-demo", "service": "checkout-api", "service_uid": uid,
                "expected_target_port": 8080, "expected_selector": {"app": "checkout-api"}}
    for phase in PHASES:
        expected[phase] = {"service": snapshot(read(work / f"{phase}-service.json")),
                           "endpoint_slices": snapshot(read(work / f"{phase}-endpointslices.json")),
                           "probes": probe_codes(read(work / f"{phase}-probes.txt"), 3, 3)}
    episode = work / "episode.json"
    require(canonical(strict_json(read(episode).decode("utf-8"))) == canonical(expected),
            "archived Episode differs from independent phase sources")
    if case != "control":
        codes = probe_codes(read(work / "convergence-probes.txt"), 3, 45)
        consecutive = 0
        for index, code in enumerate(codes):
            consecutive = consecutive + 1 if not 200 <= code < 300 else 0
            if consecutive == 3:
                require(index == len(codes) - 1, "unexpected extra convergence probes")
                break
        require(consecutive == 3, "no converged real client failure record")
    if case == "no-ready":
        zero_pods.verify(work / "zero-pods.json")
    elif case == "readiness":
        readiness_witness.verify(work)
    evaluation = run_native(native, work, "evaluate-endpoints", "--episode", episode, "--prediction", prediction)
    # Native EvaluateRaw already recomputes prediction from its raw sources
    # and validates the admin phase state. Compare the exact archived result.
    require(evaluation == read(work / "evaluation.json"), "independent Oracle result changed")
    score = strict_json(evaluation.decode("utf-8"))
    require(score["verdict"] == verdict and score["episode_id"] == episode_id and score["scenario"] == scenario
            and score["production_causality_verified"] is False
            and score["episode_sha256"] == sha(read(episode))
            and score["prediction_sha256"] == sha(read(prediction)), "Oracle verdict or binding mismatch")
    # The prediction independently re-derived by the Oracle must also bind
    # to the byte-identical observer capture source just replayed.
    pred = strict_json(read(prediction).decode("utf-8"))
    require(pred["service"]["observed"] == snapshot(read(work / "observed-service.json")) and
            pred["endpoint_slices"] == snapshot(read(work / "observed-endpointslices.json")),
            "prediction source is not the captured observer source")
    return {"case": case, "episode_sha256": score["episode_sha256"],
            "prediction_sha256": score["prediction_sha256"], "evaluation_sha256": sha(evaluation),
            "capture_sha256": sha(read(capture)), "verdict": verdict}


def verify(root, native):
    require(native.is_absolute() and native.is_file() and os.access(native, os.X_OK),
            "trusted absolute native executable required")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    cases = []
    try:
        manifest = incident_manifest.read_file(fd, "incident-manifest.json", 65536)
        require(incident_manifest.build(fd) == manifest, "invalid proof inventory")
        entries = {item["path"]: item for item in strict_json(manifest.decode("utf-8"))["artifacts"]}
        for case in CASES:
            names = BASE_INPUTS
            if case != "control":
                names += ("convergence-probes.txt",)
            if case == "no-ready":
                names += ("zero-pods.json",)
            elif case == "readiness":
                names += READINESS_INPUTS
            with TemporaryDirectory(prefix="sre-endpoint-oracle-") as directory:
                work = Path(directory)
                case_fd = os.open(case, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    for name in names:
                        raw = incident_manifest.read_file(case_fd, name)
                        entry = entries[case + "/" + name]
                        require(sha(raw) == entry["sha256"] and len(raw) == entry["size_bytes"],
                                "source changed after manifest check")
                        (work / name).write_bytes(raw)
                finally:
                    os.close(case_fd)
                cases.append(verify_case(work, native, case))
        require(incident_manifest.build(fd) == manifest
                and incident_manifest.read_file(fd, "incident-manifest.json", 65536) == manifest,
                "proof changed during Oracle replay")
    finally:
        os.close(fd)
    return {"schema_version": "sre.endpoint-lab-oracle-recheck/v1", "status": "REPLAYED",
            "manifest_sha256": sha(manifest), "cases": cases, "source_authenticated": False,
            "production_causality_verified": False, "recovery_verified": False,
            "execution_authorized": False, "production_eligible": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proof", type=Path, required=True)
    parser.add_argument("--native-cli", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.proof, args.native_cli), sort_keys=True, indent=2))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError,
            IndexError, subprocess.TimeoutExpired):
        print("UNKNOWN: downloaded lab Oracle evidence rejected", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
