#!/usr/bin/env python3
"""Actual pinned CoreDNS process on loopback; no Kubernetes or host resolver changes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time

import kind_upstream_node as node
import probe
from kind_upstream_delivery import destination, publish_report, read_regular, revision
from kind_upstream_spec import BODY, HOST, PHASES
from kind_upstream_witness import reject_constant, wire_result
from upstream_witness import packet, require, same_json, unique_object

ADDRESS = "127.0.0.1"
VERSION = "CoreDNS-1.11.3"
MAX_PROOF = 64 * 1024
MAX_BINARY = 128 * 1024 * 1024


def digest_pin(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            "invalid independent binary SHA-256")
    return value


def corefile(forward_port, upstream_port):
    return (f".:{forward_port} {{\n    bind {ADDRESS}\n    errors\n"
            f"    forward . {ADDRESS}:{upstream_port}\n}}\n")


def free_dns_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.bind((ADDRESS, 0))
        port = tcp.getsockname()[1]
        udp.bind((ADDRESS, port))
        return port


def wait_ready(process, port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        require(process.poll() is None, "CoreDNS exited before readiness")
        try:
            with socket.create_connection((ADDRESS, port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise ValueError("CoreDNS startup timeout")


def capture(binary, expected_binary_sha256):
    pin = digest_pin(expected_binary_sha256)
    binary_raw = read_regular(Path(binary), MAX_BINARY, "CoreDNS executable")
    require(hashlib.sha256(binary_raw).hexdigest() == pin, "CoreDNS binary digest mismatch")
    with tempfile.TemporaryDirectory(prefix="sre-coredns-") as directory, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream, \
            node.http_server((ADDRESS, 0)) as http:
        root = Path(directory)
        executable = root / "coredns"
        executable.write_bytes(binary_raw)
        executable.chmod(0o700)
        version = subprocess.check_output([str(executable), "-version"], text=True, timeout=5)
        require(version.splitlines()[:1] == [VERSION], "unexpected CoreDNS version")
        upstream.settimeout(6)
        upstream.bind((ADDRESS, 0))
        upstream_port = upstream.getsockname()[1]
        forward_port = free_dns_port()
        config = corefile(forward_port, upstream_port)
        (root / "Corefile").write_text(config, encoding="ascii")
        mode = root / "phase"
        callers, upstream_rows = [], []
        http_log = io.StringIO()
        with (root / "coredns.log").open("w+b") as log, redirect_stdout(http_log):
            process = subprocess.Popen([str(executable), "-conf", str(root / "Corefile")],
                                       stdout=log, stderr=subprocess.STDOUT)
            http_thread = threading.Thread(target=http.serve_forever, kwargs={"poll_interval": 0.05})
            http_thread.start()
            try:
                wait_ready(process, forward_port)
                with ThreadPoolExecutor(max_workers=1) as pool:
                    for phase in PHASES:
                        node.set_phase(phase, mode)
                        future = pool.submit(node.exchange, upstream, ADDRESS, mode)
                        wire = probe.wire_query(HOST, ADDRESS, forward_port, timeout=5)
                        upstream_rows.append(future.result(timeout=6))
                        direct = node.fetch(ADDRESS, phase, f"{ADDRESS}:{http.server_port}", http.server_port)
                        resolved = {"status": 0, "body": ""}
                        if wire["rcode"] == 0 and wire["answer_addresses"] == [ADDRESS]:
                            resolved = node.fetch(wire["answer_addresses"][0], phase, HOST, http.server_port)
                        callers.append({"phase": phase, "wire": wire,
                                        "direct_http": direct, "resolved_http": resolved})
                        require(process.poll() is None, "CoreDNS process exited during experiment")
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                http.shutdown()
                http_thread.join(timeout=5)
            require(process.returncode == 0, "CoreDNS did not terminate cleanly")
            log.seek(0)
            process_log = log.read(16385)
            require(len(process_log) <= 16384, "CoreDNS log exceeds bound")
        return {
            "schema_version": "sre.coredns-loopback-upstream/v1",
            "binary_sha256": pin, "version": version, "corefile": config,
            "forwarder_port": forward_port, "upstream_port": upstream_port,
            "http_port": http.server_port, "client": callers, "upstream": upstream_rows,
            "http": http_log.getvalue(), "coredns_log": process_log.decode("utf-8"),
        }


def review(proof, expected_binary_sha256):
    """Recompute the evidence without starting processes or accessing the binary."""
    try:
        pin = digest_pin(expected_binary_sha256)
        fields = {"schema_version", "binary_sha256", "version", "corefile", "forwarder_port",
                  "upstream_port", "http_port", "client", "upstream", "http", "coredns_log"}
        require(type(proof) is dict and set(proof) in (fields, fields | {"source_revision"}),
                "unexpected component proof fields")
        require(proof["schema_version"] == "sre.coredns-loopback-upstream/v1"
                and proof["binary_sha256"] == pin, "component schema or binary pin mismatch")
        require(proof["version"].splitlines()[0] == VERSION, "unexpected CoreDNS version")
        forward, upstream, http = (proof[key] for key in ("forwarder_port", "upstream_port", "http_port"))
        require(all(type(p) is int and 1024 <= p <= 65535 for p in (forward, upstream, http))
                and forward != upstream, "invalid local endpoints")
        require(proof["corefile"] == corefile(forward, upstream), "Corefile differs from isolated forwarder")
        log = proof["coredns_log"]
        require(isinstance(log, str) and len(log) <= 16384
                and f".:{forward} on {ADDRESS}" in log.splitlines()
                and VERSION in log.splitlines(), "CoreDNS startup witness mismatch")
        clients, rows = proof["client"], proof["upstream"]
        require(len(clients) == len(rows) == len(PHASES), "phase count mismatch")
        expected_http = []
        rcodes, direct_statuses, resolved_statuses = [], [], []
        ok = {"status": 200, "body": BODY}
        for phase, caller, row in zip(PHASES, clients, rows):
            require(caller["phase"] == row["phase"] == phase, "phase order mismatch")
            peer = row["peer"]
            require(isinstance(peer, list) and len(peer) == 2 and peer[0] == ADDRESS
                    and type(peer[1]) is int and 1024 <= peer[1] <= 65535, "invalid upstream peer")
            query = packet(row["query"])
            ident = struct.unpack("!H", query[:2])[0]
            require(query == probe.encode_dns_query(HOST, ident), "upstream query mismatch")
            received = probe.parse_dns_response(packet(row["response"]), ident, HOST)
            parsed = wire_result(caller["wire"], ADDRESS, forward)
            require(same_json(list(received), list(parsed)), "CoreDNS changed answer projection")
            good = phase != "during"
            expected_records = [{"owner": HOST, "type": 1, "class": 1, "address": ADDRESS}] if good else []
            require(parsed == (0 if good else 3, [ADDRESS] if good else [], int(good), expected_records, []),
                    "unexpected DNS phase result")
            require(same_json(caller["direct_http"], ok), "direct HTTP control failed")
            expected_http.append({"phase": phase, "peer": ADDRESS, "host": f"{ADDRESS}:{http}",
                                  "path": "/healthz", **ok})
            if good:
                require(same_json(caller["resolved_http"], ok), "DNS-dependent HTTP control failed")
                expected_http.append({"phase": phase, "peer": ADDRESS, "host": HOST, "path": "/healthz", **ok})
            else:
                require(same_json(caller["resolved_http"], {"status": 0, "body": ""}),
                        "HTTP attempted despite NXDOMAIN")
            rcodes.append(parsed[0])
            direct_statuses.append(caller["direct_http"]["status"])
            resolved_statuses.append(caller["resolved_http"]["status"])
        http_rows = [json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant)
                     for line in proof["http"].splitlines()]
        require(same_json(http_rows, expected_http), "HTTP server witness mismatch")
        return {
            "schema_version": "sre.coredns-loopback-upstream-receipt/v1",
            "verdict": "MATCHED_COREDNS_LOOPBACK_EVIDENCE",
            "scope": "standalone_coredns_component",
            "binary_sha256": pin, "client_rcodes": rcodes,
            "direct_http_statuses": direct_statuses, "resolved_http_statuses": resolved_statuses,
            "source_authenticated": False, "live_kind_verified": False,
            "production_causality_verified": False, "training_admission_authorized": False,
            "execution_authorized": False,
        }
    except (KeyError, TypeError, AttributeError, IndexError, struct.error) as exc:
        raise ValueError("invalid CoreDNS component proof structure") from exc


def review_file(path, expected_sha, binary_pin):
    source = revision(expected_sha)
    raw = read_regular(Path(path), MAX_PROOF, "CoreDNS component proof")
    proof = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    require(isinstance(proof, dict) and same_json(proof.get("source_revision"), source),
            "proof source revision mismatch")
    result = review(proof, binary_pin)
    require(revision(expected_sha) == source, "source changed during review")
    return {**result, "source_revision": source, "proof_sha256": hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    producer = sub.add_parser("capture")
    producer.add_argument("--binary", type=Path, required=True)
    producer.add_argument("--out", type=Path, required=True)
    reviewer = sub.add_parser("review")
    reviewer.add_argument("--proof", type=Path, required=True)
    for command in (producer, reviewer):
        command.add_argument("--expected-sha", required=True)
        command.add_argument("--expected-binary-sha256", required=True)
    args = parser.parse_args()
    try:
        if args.command == "capture":
            target = destination(args.out)
            source = revision(args.expected_sha)
            proof = capture(args.binary, args.expected_binary_sha256)
            review(proof, args.expected_binary_sha256)
            require(revision(args.expected_sha) == source, "source changed during capture")
            publish_report(target, {**proof, "source_revision": source})
        else:
            print(json.dumps(review_file(args.proof, args.expected_sha, args.expected_binary_sha256), sort_keys=True))
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError) as exc:
        parser.exit(3, f"UNKNOWN: {exc}\n")


if __name__ == "__main__":
    main()
