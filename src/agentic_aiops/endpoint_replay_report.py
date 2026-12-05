"""One operator command: pinned native Endpoint replay, then existing RCA rendering.

The caller selects a trusted local Go executable and an independent archive
pin and Service baseline. Recomputing an observation is not source
authentication, live recovery, root-cause verification or action authority.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from .endpoint_input import read_bounded_input
from .endpoint_report import (
    MAX_CAPTURE_BYTES, _unique_object, attach_topology_context,
    render_endpoint_rca, summarize_endpoint_capture,
)

MAX_RECEIPT_BYTES = 4096
REPLAY_TIMEOUT_SECONDS = 15


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def replay_endpoint_rca(
    capture_path: str | Path, *, native_cli: str | Path, sha256: str,
    namespace: str, service: str, uid: str, expected_target_port: int,
    expected_selector: str, topology_snapshot: str | Path | None = None,
) -> dict:
    """Return one report only after the actual native CLI accepts frozen bytes."""
    binary = Path(native_cli)
    if (not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK)
            or re.fullmatch(r"[0-9a-f]{64}", sha256) is None):
        raise ValueError("invalid native executable or archive pin")
    raw = read_bounded_input(capture_path, MAX_CAPTURE_BYTES)
    if _sha(raw) != sha256:
        raise ValueError("archive pin mismatch")
    # The original pathname is read only once. Both consumers see the private
    # copy, so replacing the supplied path between replay and rendering cannot
    # substitute another capture. The native CLI also enforces the given pin.
    with TemporaryDirectory(prefix="sre-endpoint-replay-") as work:
        frozen = Path(work) / "capture.json"
        with frozen.open("xb") as stream:
            stream.write(raw)
        summary = summarize_endpoint_capture(frozen)
        if summary["target"] != {"namespace": namespace, "name": service, "uid": uid}:
            raise ValueError("archive target mismatch")
        command = [
            str(binary), "replay-service-endpoints", f"--capture={frozen}",
            f"--sha256={sha256}", f"--namespace={namespace}", f"--service={service}",
            f"--uid={uid}", f"--expected-target-port={expected_target_port}",
            f"--expected-selector={expected_selector}",
        ]
        # Operator-trusted local executable only. Do not forward the caller's
        # credentials or diagnostic stderr. No shell, stdin or cluster flags.
        result = subprocess.run(
            command, cwd=work, env={"PATH": os.defpath, "LANG": "C.UTF-8"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=REPLAY_TIMEOUT_SECONDS, check=False,
        )
        if (result.returncode != 0 or not 0 < len(result.stdout) <= MAX_RECEIPT_BYTES
                or read_bounded_input(frozen, MAX_CAPTURE_BYTES) != raw):
            raise ValueError("native replay rejected capture")
        receipt = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_unique_object)
        classification = summary["reported_classification"]
        count = summary["reported_ready_endpoints"]
        expected = {
            "schema_version": "sre.service-endpoints-replay/v1",
            "status": "REPLAYED",
            "archive_sha256": sha256,
            "classification": classification,
            "ready_endpoints": count,
            "source_authenticated": False,
            "causality_verified": False,
            "execution_authorized": False,
        }
        if (type(receipt) is not dict or receipt != expected
                or type(receipt["ready_endpoints"]) is not int
                or any(receipt[k] is not False for k in (
                    "source_authenticated", "causality_verified", "execution_authorized"))
                or classification != ("READY_ENDPOINTS_OBSERVED" if count else "NO_READY_ENDPOINTS_OBSERVED")):
            raise ValueError("native replay receipt mismatch")

    report = render_endpoint_rca(summary)
    if topology_snapshot is not None:
        report = attach_topology_context(report, topology_snapshot)
    report["native_replay"] = {
        "receipt": receipt,
        "receipt_sha256": _sha(result.stdout),
        "observation_recomputed": True,
        "independent_baseline": {
            "target": dict(summary["target"]),
            "expected_target_port": expected_target_port,
            "expected_selector": expected_selector,
        },
        "source_authenticated": False,
        "root_cause_verified": False,
        "execution_authorized": False,
    }
    return report


def _code(value: object) -> str:
    # Render operator-controlled identifiers as inert text in Markdown.
    text = json.dumps(value, ensure_ascii=True)
    for char in ("<", ">", "&", "`"):
        text = text.replace(char, f"\\u{ord(char):04x}")
    return "`" + text + "`"


def render_replayed_endpoint_markdown(report: dict) -> str:
    observation = report["endpoint_observation"]
    replay = report["native_replay"]
    target = observation["target"]
    lines = [
        "# Endpoint RCA — offline replay",
        "",
        "**Native observation replay:** REPLAYED",
        "**Root cause:** UNKNOWN — hypotheses require independent evidence.",
        "**Source authentication / recovery / execution authority:** not established.",
        "",
        f"- Service: {_code(target['namespace'])} / {_code(target['name'])}",
        f"- Service UID: {_code(target['uid'])}",
        f"- Observation: {replay['receipt']['classification']}",
        f"- Ready endpoints: {replay['receipt']['ready_endpoints']}",
        f"- Reported observation time: {_code(observation['reported_observed_at'])}",
        f"- Capture SHA-256: {_code(observation['capture_sha256'])}",
        f"- Replay receipt SHA-256: {_code(replay['receipt_sha256'])}",
        "",
        "## Evidence",
        "",
    ]
    for evidence in report["evidence"]:
        lines.append(f"- {_code(evidence['evidence_id'])}: source-only archived Endpoint observation.")
    for name, digest in observation["source_sha256"].items():
        lines.append(f"- {name} SHA-256: {_code(digest)}")
    lines.extend(["", "## Unverified hypotheses and read-only next checks", ""])
    by_id = {item["hypothesis_id"]: item for item in report["hypotheses"]}
    for check in report["investigation_plan"]["checks"]:
        hypothesis = by_id[check["hypothesis_id"]]
        lines.append(f"- **UNVERIFIED:** {hypothesis['statement']}")
        lines.append(f"  - Evidence reference: {_code(hypothesis['evidence_ids'])}")
        lines.append(f"  - {check['verification_question']}")
        lines.append(f"  - Required evidence: {', '.join(check['required_evidence'])}")
    if not report["hypotheses"]:
        lines.append("- No outage hypothesis is inferred from this observation alone.")
    if "topology_context" in report:
        context = report["topology_context"]
        lines.extend(["", "## Separately supplied, unverified topology", "",
                      f"- Snapshot SHA-256: {_code(context['snapshot']['snapshot_sha256'])}"])
        for assessment in ("replica_assessment", "readiness_assessment"):
            for item in context[assessment]["observations"]:
                lines.append(f"- {assessment}: {_code(item['status'])} (reported snapshot only)")
    lines.extend(["", "No collection or remediation action is authorized by this report.", ""])
    return "\n".join(lines)
