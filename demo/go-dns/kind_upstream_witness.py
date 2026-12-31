#!/usr/bin/env python3
"""Review frozen Kind lab evidence, without access to Kubernetes or producer code."""
import argparse
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import re
import subprocess

import probe
from kind_upstream_delivery import add_revision_arguments, read_regular, revision
from kind_upstream_spec import BODY, DNS_PORT, HOST, HTTP_PORT, NAMESPACE, PHASES, PODS, SCRIPTS, corefile, lab_pod
from upstream_witness import packet, require, same_json, unique_object

MAX_PROOF_BYTES = 512 * 1024
HERE = Path(__file__).resolve().parent


def ipv4(value):
    require(isinstance(value, str), "expected IPv4 literal")
    address = ipaddress.IPv4Address(value)
    require(address.is_private and not (address.is_loopback or address.is_unspecified
                                        or address.is_link_local or address.is_multicast),
            "expected private non-loopback Kind IPv4 address")
    return str(address)


def metadata(obj, name):
    meta = obj["metadata"]
    require(meta["namespace"] == NAMESPACE and meta["name"] == name, "resource identity mismatch")
    require(isinstance(meta["uid"], str) and bool(meta["uid"]), "missing resource UID")
    require(not meta.get("deletionTimestamp"), "resource being deleted")
    return meta["uid"]


def pod_snapshot(snapshot, service_ip):
    require(snapshot["kind"] in ("List", "PodList"), "expected Pod list")
    items = snapshot["items"]
    require(isinstance(items, list) and len(items) == len(PODS), "unexpected Pod count")
    result = {}
    for pod in items:
        name = pod["metadata"]["name"]
        require(name in PODS and name not in result, "unexpected or duplicate lab Pod")
        uid = metadata(pod, name)
        expected = lab_pod(name, service_ip)
        spec = pod["spec"]
        require(spec["automountServiceAccountToken"] is False and spec["restartPolicy"] == "Never"
                and spec["enableServiceLinks"] is False
                and not spec.get("hostNetwork") and not spec.get("hostPID") and not spec.get("hostIPC")
                and same_json(spec["securityContext"], expected["spec"]["securityContext"])
                and not spec.get("initContainers")
                and not spec.get("ephemeralContainers"), "lab Pod isolation mismatch")
        require(pod["metadata"]["labels"]["lab"] == name, "lab Pod label mismatch")
        require(len(spec["containers"]) == 1, "unexpected lab container count")
        container = spec["containers"][0]
        expected_container = expected["spec"]["containers"][0]
        for key in ("name", "image", "command", "securityContext"):
            require(same_json(container[key], expected_container[key]), "lab container contract mismatch")
        mounts = container["volumeMounts"]
        require(len(mounts) == 1, "unexpected container mount count")
        mount = mounts[0]
        require(all(same_json(mount[key], value)
                    for key, value in expected_container["volumeMounts"][0].items())
                and not mount.get("subPath") and not mount.get("subPathExpr"),
                "unexpected container mount")
        require(not container.get("args") and not container.get("env") and not container.get("envFrom"),
                "unexpected container overrides")
        volumes = spec["volumes"]
        require(len(volumes) == 1 and volumes[0]["name"] == expected["spec"]["volumes"][0]["name"]
                and volumes[0]["configMap"]["name"] == volumes[0]["name"],
                "unexpected lab volume")
        status = pod["status"]
        require(status["phase"] == "Running" and len(status["containerStatuses"]) == 1,
                "lab Pod must be running")
        cs = status["containerStatuses"][0]
        require(cs["name"] == "lab" and cs["ready"] is True and same_json(cs["restartCount"], 0)
                and bool(cs["state"]["running"]["startedAt"]), "lab container not continuously running")
        for key in ("containerID", "imageID"):
            require(isinstance(cs[key], str) and bool(cs[key]), "missing runtime identity")
        result[name] = [uid, ipv4(status["podIP"]), cs["containerID"], cs["imageID"],
                        cs["state"]["running"]["startedAt"]]
    for i in range(3):
        require(len({entry[i] for entry in result.values()}) == len(PODS), "lab Pod identities overlap")
    return result


def service_snapshot(obj):
    uid = metadata(obj, "http")
    spec = obj["spec"]
    require(spec["type"] == "ClusterIP" and same_json(spec["selector"], {"lab": "http"})
            and len(spec["ports"]) == 1, "unexpected HTTP Service")
    port = spec["ports"][0]
    require(same_json(port["port"], HTTP_PORT) and same_json(port["targetPort"], HTTP_PORT)
            and port["protocol"] == "TCP", "HTTP Service port mismatch")
    return [uid, ipv4(spec["clusterIP"])]


def reject_constant(_):
    raise ValueError("nonfinite evidence number")


def log_rows(log, size):
    require(isinstance(log, str), "expected original JSON-lines log")
    lines = log.splitlines()
    require(len(lines) == size, "unexpected witness log count")
    return [json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant) for line in lines]


def wire_result(wire, server, port=DNS_PORT):
    qid = wire["query_id"]
    require(type(qid) is int and 0 <= qid <= 65535, "invalid client transaction")
    raw = packet(wire["response_base64"])
    rcode, addresses, count, records, chain = probe.parse_dns_response(raw, qid, HOST)
    expected = {
        "schema_version": "sre.dns-wire/v1", "server": server,
        "server_port": port, "query_id": qid, "query_name": HOST,
        "query_type": "A", "rcode": rcode, "answer_addresses": addresses,
        "response_sha256": hashlib.sha256(raw).hexdigest(),
        "response_base64": base64.b64encode(raw).decode("ascii"),
        "error": "", "transport_error_kind": "",
        "answer_metadata_version": "dns-answer/v1", "answer_count": count,
        "answer_records": records, "cname_chain": chain,
    }
    require(same_json(wire, expected), "client DNS projection mismatch")
    return rcode, addresses, count, records, chain


def _review(proof):
    require(proof["schema_version"] == "sre.kind-upstream-dns/v1", "unknown proof schema")
    rows = proof["phases"]
    require(isinstance(rows, list) and len(rows) == len(PHASES), "expected exactly three phases")
    scripts = proof["scripts_config"]
    metadata(scripts, "scripts")
    require(scripts["immutable"] is True and not scripts.get("binaryData")
            and same_json(scripts["data"], {name: (HERE / name).read_text() for name in SCRIPTS}),
            "lab script ConfigMap differs from reviewer checkout")
    upstream = log_rows(proof["upstream_log"], 3)
    http = log_rows(proof["http_log"], 5)
    expected_http = []
    baseline = None
    rcodes, direct, resolved = [], [], []
    for phase, row, up in zip(PHASES, rows, upstream):
        client = row["client"]
        require(row["phase"] == client["phase"] == up["phase"] == phase, "phase order mismatch")
        svc = service_snapshot(row["service"])
        ip = svc[1]
        pods = pod_snapshot(row["pods_before"], ip)
        require(pods == pod_snapshot(row["pods_after"], ip), "Pod identity changed within phase")
        require(ip not in {identity[1] for identity in pods.values()}, "Service IP overlaps Pod IP")
        config = row["forwarder_config"]
        config_uid = metadata(config, "forwarder-config")
        require(config["immutable"] is True and same_json(config["data"], {"Corefile": corefile(pods["upstream"][1])})
                and not config.get("binaryData"), "CoreDNS forwarder configuration mismatch")
        # Freeze the identity and configuration version across all three phases.
        version = config["metadata"]["resourceVersion"]
        require(isinstance(version, str) and bool(version), "missing CoreDNS config version")
        current = [svc, pods, config_uid, version]
        if baseline is None:
            baseline = current
        require(current == baseline, "lab resource identity or config changed")

        parsed = wire_result(client["wire"], pods["forwarder"][1])
        peer = up["peer"]
        require(isinstance(peer, list) and len(peer) == 2 and peer[0] == pods["forwarder"][1]
                and type(peer[1]) is int and 1 <= peer[1] <= 65535, "upstream sender is not CoreDNS Pod")
        query = packet(up["query"])
        upstream_id = struct.unpack("!H", query[:2])[0]
        require(query == probe.encode_dns_query(HOST, upstream_id), "upstream query mismatch")
        upstream_parsed = probe.parse_dns_response(packet(up["response"]), upstream_id, HOST)
        # A real forwarder may preserve or rewrite transaction IDs and encoding;
        # validate each hop and require the same complete answer projection.
        require(same_json(list(parsed), list(upstream_parsed)), "upstream response disagrees with client")
        good = phase != "during"
        expected_records = [{"owner": HOST, "type": 1, "class": 1, "address": ip}] if good else []
        require(parsed == (0 if good else 3, [ip] if good else [], int(good), expected_records, []),
                "unexpected DNS response for phase")

        ok = {"status": 200, "body": BODY}
        require(same_json(client["direct_http"], ok), "direct-IP HTTP control failed")
        expected_http.append({"phase": phase, "peer": pods["client"][1],
                              "host": f"{ip}:{HTTP_PORT}", "path": "/healthz", **ok})
        if good:
            require(same_json(client["resolved_http"], ok), "DNS-dependent HTTP control failed")
            expected_http.append({"phase": phase, "peer": pods["client"][1],
                                  "host": HOST, "path": "/healthz", **ok})
        else:
            require(same_json(client["resolved_http"], {"status": 0, "body": ""}),
                    "name-dependent HTTP must not be attempted during NXDOMAIN")
        rcodes.append(parsed[0])
        direct.append(client["direct_http"]["status"])
        resolved.append(client["resolved_http"]["status"])
    require(same_json(http, expected_http), "HTTP server witness mismatch")
    return {
        "schema_version": "sre.kind-upstream-dns-receipt/v1",
        "verdict": "MATCHED_KIND_UPSTREAM_DNS_EVIDENCE",
        "scope": "dedicated_coredns_forwarder_same_pod_evidence_contract",
        "client_rcodes": rcodes, "direct_http_statuses": direct,
        "resolved_http_statuses": resolved,
        "live_kind_verified": False, "source_authenticated": False,
        "production_causality_verified": False, "execution_authorized": False,
    }


def review(proof):
    try:
        return _review(proof)
    except (KeyError, TypeError, IndexError, struct.error) as exc:
        raise ValueError("invalid Kind proof structure") from exc


def receipt_bytes(result):
    return (json.dumps(result, sort_keys=True) + "\n").encode("utf-8")


def review_file(path, expected_sha, run_id=None, run_attempt=None, *,
                receipt=None, expected_receipt_sha256=None):
    source = revision(expected_sha, run_id, run_attempt)
    require((receipt is None) == (expected_receipt_sha256 is None),
            "receipt path and independent hash pin must be supplied together")
    raw = read_regular(Path(path), MAX_PROOF_BYTES, "Kind DNS proof")
    require(bool(raw), "empty proof")
    proof = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    require(type(proof) is dict and set(proof) == {
        "schema_version", "phases", "scripts_config", "upstream_log", "http_log", "source_revision",
    }, "unexpected or unpinned Kind proof fields")
    require(same_json(proof["source_revision"], source), "proof source revision or run mismatch")
    result = {**review(proof), "schema_version": "sre.kind-upstream-dns-receipt/v2",
              "source_revision": source, "proof_sha256": hashlib.sha256(raw).hexdigest(),
              "training_admission_authorized": False,
              "promotion_status": "PENDING_INDEPENDENT_LIVE_ACCEPTANCE"}
    if receipt is not None:
        require(isinstance(expected_receipt_sha256, str)
                and re.fullmatch(r"[0-9a-f]{64}", expected_receipt_sha256) is not None,
                "invalid independent receipt SHA-256 pin")
        delivered = read_regular(Path(receipt), 16 * 1024, "Kind DNS receipt")
        require(hashlib.sha256(delivered).hexdigest() == expected_receipt_sha256,
                "delivered receipt differs from independent hash pin")
        require(delivered == receipt_bytes(result), "receipt differs from independent replay")
    require(revision(expected_sha, run_id, run_attempt) == source,
            "source revision changed during replay")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proof", type=Path, required=True)
    add_revision_arguments(parser)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--expected-receipt-sha256")
    args = parser.parse_args()
    try:
        result = review_file(args.proof, args.expected_sha, args.run_id, args.run_attempt,
                             receipt=args.receipt, expected_receipt_sha256=args.expected_receipt_sha256)
    except (ValueError, OSError, RecursionError, subprocess.SubprocessError) as exc:
        parser.exit(3, f"UNKNOWN: {exc}\n")
    print(receipt_bytes(result).decode("utf-8"), end="")


if __name__ == "__main__":
    main()
