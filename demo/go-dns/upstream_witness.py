#!/usr/bin/env python3
"""Replay a bounded loopback upstream DNS experiment; not source attestation."""
import argparse
import base64
import binascii
import hashlib
import json
import struct
from pathlib import Path

import probe

HOST = "checkout-upstream.golden.test"
ADDRESS = "127.0.0.1"
BODY = "checkout-upstream-ok"
PHASES = ("before", "during", "after")
MAX_PROOF_BYTES = 64 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def packet(value):
    require(isinstance(value, str) and len(value) <= 5464, "invalid packet encoding")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid packet encoding") from exc
    require(12 <= len(raw) <= probe.MAX_PACKET_BYTES, "packet size outside bounds")
    return raw


def endpoint(value):
    require(
        isinstance(value, list) and len(value) == 2 and value[0] == ADDRESS
        and type(value[1]) is int and 1024 <= value[1] <= 65535,
        "expected bounded loopback endpoint",
    )
    return value


def same_json(actual, expected):
    # Python equality conflates JSON booleans with integers; compare the
    # canonical JSON representations for exact evidence projections.
    return json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def _review(proof):
    require(proof["schema_version"] == "sre.loopback-upstream-dns/v1", "unknown proof schema")
    endpoints = proof["endpoints"]
    forwarder = endpoint(endpoints["forwarder"])
    upstream = endpoint(endpoints["upstream"])
    forwarder_source = endpoint(endpoints["forwarder_source"])
    http = endpoint(endpoints["http"])
    require(len({forwarder[1], upstream[1], forwarder_source[1]}) == 3, "DNS endpoints overlap")
    caller_pid = proof["caller_pid"]
    require(type(caller_pid) is int and caller_pid > 0, "invalid caller identity")
    clients, forwards, upstreams = (proof[name] for name in ("client", "forwarder", "upstream"))
    for rows in (clients, forwards, upstreams):
        require(isinstance(rows, list) and len(rows) == 3, "expected exactly three phases")
    expected_http = []
    rcodes, direct, resolved = [], [], []
    for phase, client, fwd, up in zip(PHASES, clients, forwards, upstreams):
        require(client["phase"] == fwd["phase"] == up["phase"] == phase, "phase order mismatch")
        require(client["caller_pid"] == caller_pid, "caller identity changed")
        require(fwd["upstream_peer"] == upstream and up["peer"] == forwarder_source,
                "upstream transport endpoint mismatch")
        endpoint(fwd["client_peer"])
        require(fwd["client_peer"] not in (forwarder, upstream, forwarder_source),
                "client endpoint overlaps DNS responder")
        cq = packet(fwd["client_query"])
        uq = packet(fwd["upstream_query"])
        ur = packet(fwd["upstream_response"])
        cr = packet(fwd["client_response"])
        wire = client["wire"]
        qid = wire["query_id"]
        require(type(qid) is int and 0 <= qid <= 65535, "invalid client transaction")
        upstream_id = struct.unpack("!H", uq[:2])[0]
        require(upstream_id != qid, "forwarder did not separate transactions")
        require(cq == probe.encode_dns_query(HOST, qid)
                and uq == probe.encode_dns_query(HOST, upstream_id), "query mismatch")
        require(packet(up["query"]) == uq and packet(up["response"]) == ur,
                "independent upstream witness mismatch")
        require(packet(wire["response_base64"]) == cr, "client response mismatch")
        require(cr[:2] == cq[:2] and ur[:2] == uq[:2] and cr[2:] == ur[2:],
                "response altered by forwarder")
        rcode, addresses, count, records, chain = probe.parse_dns_response(cr, qid, HOST)
        require(probe.parse_dns_response(ur, upstream_id, HOST)
                == (rcode, addresses, count, records, chain), "upstream response mismatch")
        good = phase != "during"
        require(up["mode"] == ("a" if good else "nxdomain"), "fault control mismatch")
        require(rcode == (0 if good else 3) and addresses == ([ADDRESS] if good else [])
                and count == int(good) and chain == [], "unexpected DNS phase result")
        expected_wire = {
            "schema_version": "sre.dns-wire/v1", "server": ADDRESS,
            "server_port": forwarder[1], "query_id": qid, "query_name": HOST,
            "query_type": "A", "rcode": rcode, "answer_addresses": addresses,
            "response_sha256": hashlib.sha256(cr).hexdigest(),
            "response_base64": base64.b64encode(cr).decode("ascii"),
            "error": "", "transport_error_kind": "",
            "answer_metadata_version": "dns-answer/v1", "answer_count": count,
            "answer_records": records, "cname_chain": chain,
        }
        require(same_json(wire, expected_wire), "client DNS projection mismatch")
        healthy_http = {"status": 200, "body": BODY}
        require(same_json(client["direct_http"], healthy_http), "direct HTTP control failed")
        expected_http.append({"host": f"{ADDRESS}:{http[1]}", "path": "/healthz", **healthy_http})
        if good:
            require(same_json(client["resolved_http"], healthy_http), "resolved HTTP control failed")
            expected_http.append({"host": HOST, "path": "/healthz", **healthy_http})
        else:
            require(same_json(client["resolved_http"], {"status": 0, "body": ""}),
                    "name-based HTTP must not be attempted on NXDOMAIN")
        rcodes.append(rcode)
        direct.append(client["direct_http"]["status"])
        resolved.append(client["resolved_http"]["status"])
    require(same_json(proof["http"], expected_http), "independent HTTP witness mismatch")
    return {
        "schema_version": "sre.loopback-upstream-dns-receipt/v1",
        "verdict": "MATCHED_LOOPBACK_UPSTREAM_DNS_RECOVERY",
        "scope": "controlled_loopback_udp_forwarder",
        "client_rcodes": rcodes,
        "direct_http_statuses": direct,
        "resolved_http_statuses": resolved,
        "live_kind_verified": False,
        "source_authenticated": False,
        "production_causality_verified": False,
        "execution_authorized": False,
    }


def review(proof):
    try:
        return _review(proof)
    except (KeyError, TypeError, IndexError, struct.error) as exc:
        raise ValueError("invalid upstream proof structure") from exc


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def review_file(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_PROOF_BYTES + 1)
    require(0 < len(raw) <= MAX_PROOF_BYTES, "proof size outside bounds")
    result = review(json.loads(raw, object_pairs_hook=unique_object))
    return {**result, "proof_sha256": hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proof", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = review_file(args.proof)
    except (ValueError, OSError, RecursionError) as exc:
        parser.exit(3, f"UNKNOWN: {exc}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
