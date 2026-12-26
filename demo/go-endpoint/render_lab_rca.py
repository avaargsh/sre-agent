#!/usr/bin/env python3
"""Re-render downloaded Endpoint lab captures with the installed RCA CLI.

A lab manifest and local capture pins establish byte continuity, not source
authentication. The Service UID comes from separate test-admin snapshots;
the namespace, name, port and selector are fixed by this disposable lab.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import check_replay
import incident_manifest
import verify_lab_oracle

CASES = {"control": "READY_ENDPOINTS_OBSERVED",
         "no-ready": "NO_READY_ENDPOINTS_OBSERVED",
         "readiness": "NO_READY_ENDPOINTS_OBSERVED"}
NAMESPACE, SERVICE, PORT, SELECTOR = "golden-demo", "checkout-api", 8080, "app=checkout-api"
INPUTS = ("observer-capture.json", "observer-capture.sha256", "observer-replay.json",
          "prediction.json", "before-service.json", "during-service.json", "after-service.json")
MAX_REPORT = 128 << 10


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    result = json.loads(raw, object_pairs_hook=check_replay.unique,
                        parse_constant=check_replay.reject_constant)
    require(type(result) is dict, "expected JSON object")
    return result


def uid_from_snapshot(raw):
    service = decode(raw)
    meta = service["metadata"]
    require(service["kind"] == "Service" and service["apiVersion"] == "v1"
            and meta["namespace"] == NAMESPACE and meta["name"] == SERVICE
            and type(meta["uid"]) is str and 0 < len(meta["uid"]) <= 256,
            "wrong admin Service identity")
    return meta["uid"]


def run_cli(cli, native, work, pin, uid, format_name):
    command = [str(cli), "replay-endpoint-rca", str(work / INPUTS[0]),
               "--native-cli", str(native), "--sha256", pin,
               "--namespace", NAMESPACE, "--service", SERVICE, "--uid", uid,
               "--expected-target-port", str(PORT), "--expected-selector", SELECTOR,
               "--format", format_name]
    result = subprocess.run(command, cwd=work, env={"PATH": os.defpath,
                            "LANG": "C.UTF-8", "PYTHONNOUSERSITE": "1", "PYTHONSAFEPATH": "1"},
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
    require(result.returncode == 0 and not result.stderr
            and 0 < len(result.stdout) <= MAX_REPORT, "RCA CLI failed")
    return result.stdout


def render(root, out, cli, native, *, recheck_oracle=False):
    require(all(p.is_absolute() and p.is_file() and os.access(p, os.X_OK)
                for p in (cli, native)), "trusted absolute executable paths required")
    root, out = root.absolute(), out.absolute()
    require(not out.resolve().is_relative_to(root.resolve()) and not out.exists() and not out.is_symlink(),
            "new report output outside proof directory required")
    reports, cases = {}, []
    oracle = verify_lab_oracle.verify(root, native) if recheck_oracle else None
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        manifest = incident_manifest.read_file(descriptor, "incident-manifest.json", 65536)
        require(incident_manifest.build(descriptor) == manifest, "invalid lab manifest")
        if oracle is not None:
            require(oracle["manifest_sha256"] == sha(manifest), "Oracle and RCA proof inventories differ")
        inventory = {item["path"]: item for item in decode(manifest)["artifacts"]}
        for case, classification in CASES.items():
            with TemporaryDirectory(prefix="endpoint-lab-rca-") as directory:
                work = Path(directory)
                fd = os.open(case, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                try:
                    for name in INPUTS:
                        raw = incident_manifest.read_file(fd, name)
                        entry = inventory[case + "/" + name]
                        require(sha(raw) == entry["sha256"] and len(raw) == entry["size_bytes"],
                                "artifact changed after manifest verification")
                        (work / name).write_bytes(raw)
                finally:
                    os.close(fd)
                capture, pinfile, receipt, pred, *snapshots = [work / name for name in INPUTS]
                check_replay.verify(capture, pinfile, receipt, pred)
                pin = pinfile.read_text(encoding="ascii").strip()
                uids = [uid_from_snapshot(p.read_bytes()) for p in snapshots]
                require(len(set(uids)) == 1, "admin Service UID changed")
                original = receipt.read_bytes()
                claim = decode(original)
                require(claim["classification"] == classification, "unexpected lab observation")
                report = run_cli(cli, native, work, pin, uids[0], "json")
                body = decode(report)
                replay, observed = body["native_replay"], body["endpoint_observation"]
                require(replay["receipt"] == claim and replay["receipt_sha256"] == sha(original)
                        and type(replay["receipt"]["ready_endpoints"]) is int
                        and replay["observation_recomputed"] is True
                        and body["schema_version"] == "rca-report/v1"
                        and observed["capture_sha256"] == pin
                        and observed["reported_classification"] == claim["classification"]
                        and type(observed["reported_ready_endpoints"]) is int
                        and observed["reported_ready_endpoints"] == claim["ready_endpoints"]
                        and observed["source_authenticated"] is False
                        and observed["root_cause_verified"] is False
                        and observed["execution_authorized"] is False
                        and observed["target"] == {"namespace": NAMESPACE, "name": SERVICE, "uid": uids[0]}
                        and body["independently_verified"] is False and body["execution_authorized"] is False
                        and replay["root_cause_verified"] is False and replay["source_authenticated"] is False
                        and replay["execution_authorized"] is False, "RCA not bound to frozen replay")
                markdown = run_cli(cli, native, work, pin, uids[0], "markdown")
                lines = markdown.splitlines()
                for prefix, value in ((b"- Observation: ", classification),
                                      (b"- Ready endpoints: ", str(claim["ready_endpoints"]))):
                    require([line for line in lines if line.startswith(prefix)] == [prefix + value.encode("ascii")],
                            "printable RCA observation mismatch")
                require(b"Root cause:** UNKNOWN" in markdown and pin.encode() in markdown
                        and sha(original).encode() in markdown, "printable RCA not bound to replay")
                reports[f"{case}.json"], reports[f"{case}.md"] = report, markdown
                cases.append({"case": case, "archive_sha256": pin, "native_receipt_sha256": sha(original),
                              "classification": classification, "ready_endpoints": claim["ready_endpoints"],
                              "report_sha256": sha(report), "markdown_sha256": sha(markdown)})
        require(incident_manifest.build(descriptor) == manifest
                and incident_manifest.read_file(descriptor, "incident-manifest.json", 65536) == manifest,
                "proof changed during reporting")
    finally:
        os.close(descriptor)
    receipt = {"schema_version": "sre.endpoint-lab-rca/v1", "manifest_sha256": sha(manifest),
               "status": "REPLAYED", "cases": cases, "source_authenticated": False,
               "causality_verified": False, "recovery_verified": False,
               "execution_authorized": False, "production_eligible": False}
    if oracle is not None:
        oracle_raw = (json.dumps(oracle, sort_keys=True, indent=2) + "\n").encode("utf-8")
        reports["oracle-recheck.json"] = oracle_raw
        receipt["oracle_recheck_sha256"] = sha(oracle_raw)
    # Publish only after every case succeeds. The receipt is written last;
    # absence of the receipt means an incomplete output, never a success.
    out.mkdir(mode=0o700)
    for name, raw in reports.items():
        with (out / name).open("xb") as stream:
            stream.write(raw)
    with (out / "rca-receipt.json").open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, sort_keys=True, indent=2)
        stream.write("\n")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("proof", "out", "cli", "native-cli"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--recheck-oracle", action="store_true",
                        help="require independent phase/Oracle replay before publishing any reports")
    args = parser.parse_args()
    try:
        print(json.dumps(render(args.proof, args.out, args.cli, args.native_cli, recheck_oracle=args.recheck_oracle), sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError,
            IndexError, subprocess.TimeoutExpired):
        print("UNKNOWN: lab RCA rendering rejected", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
