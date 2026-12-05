"""Bounded one-shot DNS and direct-Service-IP probe for a disposable Kind lab."""
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import socket
import struct
import time


MAX_PACKET_BYTES = 4096


def encode_dns_query(host, query_id):
    labels = host.rstrip(".").split(".")
    if not labels or any(not label or len(label.encode("idna")) > 63 for label in labels):
        raise ValueError("invalid DNS query name")
    qname = b"".join(bytes([len(label.encode("idna"))]) + label.encode("idna") for label in labels) + b"\0"
    return struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def decode_name(packet, offset):
    labels = []
    position = offset
    next_offset = None
    seen = set()
    total = 0
    for _ in range(128):
        if position >= len(packet):
            raise ValueError("truncated DNS name")
        length = packet[position]
        if length & 0xC0 == 0xC0:
            if position + 1 >= len(packet):
                raise ValueError("truncated DNS compression pointer")
            target = ((length & 0x3F) << 8) | packet[position + 1]
            if target >= position or target >= len(packet) or target in seen:
                raise ValueError("invalid DNS compression pointer")
            seen.add(target)
            if next_offset is None:
                next_offset = position + 2
            position = target
            continue
        if length & 0xC0:
            raise ValueError("reserved DNS label encoding")
        position += 1
        if length == 0:
            return ".".join(labels).lower(), next_offset if next_offset is not None else position
        if length > 63 or position + length > len(packet):
            raise ValueError("invalid or truncated DNS label")
        total += length + 1
        if total > 253:
            raise ValueError("DNS name too long")
        labels.append(packet[position:position + length].decode("ascii").lower())
        position += length
    raise ValueError("DNS compression depth exceeded")


def skip_record(packet, offset):
    _, offset = decode_name(packet, offset)
    if offset + 10 > len(packet):
        raise ValueError("truncated DNS record")
    length = struct.unpack("!H", packet[offset + 8:offset + 10])[0]
    end = offset + 10 + length
    if end > len(packet):
        raise ValueError("truncated DNS record data")
    return end


def parse_dns_response(packet, query_id, host):
    if len(packet) < 12 or len(packet) > MAX_PACKET_BYTES:
        raise ValueError("DNS response size outside bounds")
    ident, flags, qd, an, ns, ar = struct.unpack("!6H", packet[:12])
    if ident != query_id or not flags & 0x8000 or flags & 0x7800 or flags & 0x0200:
        raise ValueError("DNS response ID/flags mismatch")
    if qd != 1 or an + ns + ar > 64:
        raise ValueError("DNS response record count outside bounds")
    name, offset = decode_name(packet, 12)
    if offset + 4 > len(packet):
        raise ValueError("truncated DNS question")
    qtype, qclass = struct.unpack("!HH", packet[offset:offset + 4])
    offset += 4
    if name != host.rstrip(".").lower() or qtype != 1 or qclass != 1:
        raise ValueError("DNS response question mismatch")

    answers = []
    answer_records = []
    cname_targets = {}
    for _ in range(an):
        owner, offset = decode_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("truncated DNS answer header")
        typ, klass, _, length = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        rdata_start = offset
        rdata_end = rdata_start + length
        if rdata_end > len(packet):
            raise ValueError("truncated DNS answer data")
        record = {"owner": owner, "type": typ, "class": klass}
        if klass == 1 and typ == 1:
            if length != 4:
                raise ValueError("invalid IPv4 answer length")
            record["address"] = str(ipaddress.IPv4Address(packet[rdata_start:rdata_end]))
        elif klass == 1 and typ == 5:
            target, consumed = decode_name(packet, rdata_start)
            if consumed != rdata_end:
                raise ValueError("CNAME target length disagrees with RDATA")
            record["target"] = target
            if owner in cname_targets and cname_targets[owner] != target:
                raise ValueError("conflicting CNAME targets for one owner")
            cname_targets[owner] = target
        answer_records.append(record)
        offset = rdata_end
    for _ in range(ns + ar):
        offset = skip_record(packet, offset)
    if offset != len(packet):
        raise ValueError("unexpected trailing DNS bytes")

    current = name
    visited = {name}
    cname_chain = []
    for _ in range(16):
        if current not in cname_targets:
            break
        target = cname_targets[current]
        if target in visited:
            raise ValueError("CNAME chain contains a loop")
        visited.add(target)
        cname_chain.append(target)
        current = target
    if current in cname_targets:
        raise ValueError("CNAME chain exceeds hop limit")
    for record in answer_records:
        if record["class"] != 1:
            continue
        if record["type"] == 1:
            if record["owner"] != current:
                raise ValueError("A answer owner is outside the pinned CNAME chain")
            if record["owner"] in cname_targets:
                raise ValueError("CNAME owner also carries an A answer")
            answers.append(record["address"])
        elif record["type"] == 5 and record["owner"] not in visited:
            raise ValueError("CNAME answer owner is outside the pinned query chain")
    if flags & 0xF != 0 and answers:
        raise ValueError("DNS error RCODE carries a contradictory A answer")
    return flags & 0xF, sorted(set(answers)), an, answer_records, cname_chain


def wire_query(host, server, port=53, timeout=2):
    query_id = int.from_bytes(os.urandom(2), "big")
    result = {
        "schema_version": "sre.dns-wire/v1",
        "server": server,
        "server_port": port,
        "query_id": query_id,
        "query_name": host,
        "query_type": "A",
        "rcode": -1,
        "answer_addresses": [],
        "response_sha256": "",
        "response_base64": "",
        "error": "",
        "transport_error_kind": "",
    }
    try:
        parsed_server = ipaddress.ip_address(server)
        family = socket.AF_INET6 if parsed_server.version == 6 else socket.AF_INET
        target = (server, port, 0, 0) if family == socket.AF_INET6 else (server, port)
        query = encode_dns_query(host, query_id)
        with socket.socket(family, socket.SOCK_DGRAM) as client:
            client.settimeout(timeout)
            client.connect(target)
            client.send(query)
            # Read one extra byte so a truncated oversized datagram cannot
            # masquerade as a valid response at the exact packet limit.
            response = client.recv(MAX_PACKET_BYTES + 1)
        result["response_sha256"] = hashlib.sha256(response).hexdigest()
        result["response_base64"] = base64.b64encode(response).decode("ascii")
        rcode, answers, answer_count, answer_records, cname_chain = parse_dns_response(response, query_id, host)
        result["rcode"] = rcode
        result["answer_addresses"] = answers
        result["answer_metadata_version"] = "dns-answer/v1"
        result["answer_count"] = answer_count
        result["answer_records"] = answer_records
        result["cname_chain"] = cname_chain
    except socket.timeout as exc:
        result["transport_error_kind"] = "timeout"
        result["error"] = str(exc)[:512]
    except ConnectionRefusedError as exc:
        result["transport_error_kind"] = "connection_refused"
        result["error"] = str(exc)[:512]
    except OSError as exc:
        result["transport_error_kind"] = "transport_error"
        result["error"] = str(exc)[:512]
    except ValueError as exc:
        result["error"] = str(exc)[:512]
    return result


def first_nameserver(resolver):
    for line in resolver.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] == "nameserver":
            return fields[1]
    raise ValueError("no nameserver in resolver configuration")


def http_status(host):
    connection = http.client.HTTPConnection(host, 8080, timeout=4)
    try:
        connection.request("GET", "/healthz")
        response = connection.getresponse()
        response.read(1024)
        return response.status, ""
    except (OSError, TimeoutError) as exc:
        return 0, str(exc)[:256]
    finally:
        connection.close()


def run_probe():
    host = os.environ["SERVICE_HOST"]
    service_ip = os.environ["SERVICE_IP"]
    with open("/etc/resolv.conf", "r", encoding="utf-8") as stream:
        resolver = stream.read()
    server = first_nameserver(resolver)
    wire = wire_query(host, server)
    addresses = []
    dns_error = ""
    try:
        for address in socket.getaddrinfo(host, 8080, family=socket.AF_INET, type=socket.SOCK_STREAM):
            addresses.append(address[4][0])
        addresses = sorted(set(addresses))
    except (socket.gaierror, OSError) as exc:
        dns_error = str(exc)[:512]
    dns_ok = bool(addresses) and not dns_error
    name_http, _ = http_status(host) if dns_ok else (0, "")
    direct_attempts = []
    direct_errors = []
    for _ in range(8):
        status, reason = http_status(service_ip)
        direct_attempts.append(status)
        direct_errors.append(reason)
        if status == 200:
            break
        time.sleep(1)
    direct_http = direct_attempts[-1]
    return {
        "schema_version": "sre.dns-probe/v1",
        "host": host,
        "service_ip": service_ip,
        "resolver": resolver,
        "dns_ok": dns_ok,
        "dns_addresses": addresses,
        "dns_error": dns_error,
        "name_http_status": name_http,
        "direct_http_status": direct_http,
        "direct_http_attempts": direct_attempts,
        "direct_http_errors": direct_errors,
        "dns_wire": wire,
    }


if __name__ == "__main__":
    print(json.dumps(run_probe(), sort_keys=True, separators=(",", ":")), flush=True)
