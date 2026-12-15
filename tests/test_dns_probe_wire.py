"""Exercise the real bounded DNS wire probe against localhost UDP responders."""
import importlib.util
import socket
import struct
import threading
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "demo/go-dns/probe.py"
SPEC = importlib.util.spec_from_file_location("sre_dns_probe", MODULE_PATH)
PROBE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROBE)


def response(query, rcode=0, address="10.96.0.88", *, wrong_id=False):
    ident, _, qd, _, _, _ = struct.unpack("!6H", query[:12])
    assert qd == 1
    _, offset = PROBE.decode_name(query, 12)
    question_end = offset + 4
    packet = bytearray(query[:12])
    struct.pack_into("!H", packet, 0, (ident + 1) & 0xFFFF if wrong_id else ident)
    struct.pack_into("!H", packet, 2, 0x8180 | rcode)
    struct.pack_into("!H", packet, 4, 1)
    struct.pack_into("!H", packet, 6, 1 if address else 0)
    packet.extend(query[12:question_end])
    if address:
        packet.extend(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04")
        packet.extend(socket.inet_aton(address))
    return bytes(packet)


def serve_once(make):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def worker():
        try:
            query, peer = server.recvfrom(4096)
            server.sendto(make(query), peer)
        finally:
            server.close()

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    return port, thread


def test_wire_query_preserves_and_verifies_a_answer():
    port, thread = serve_once(lambda query: response(query))
    got = PROBE.wire_query("checkout-api.golden-demo.svc.cluster.local", "127.0.0.1", port, 1)
    thread.join(2)
    assert got["server_port"] == port
    assert got["rcode"] == 0
    assert got["answer_addresses"] == ["10.96.0.88"]
    assert got["answer_metadata_version"] == "dns-answer/v1"
    assert got["answer_count"] == 1
    assert got["answer_records"] == [{
        "owner": "checkout-api.golden-demo.svc.cluster.local",
        "type": 1,
        "class": 1,
        "address": "10.96.0.88",
    }]
    assert len(got["response_sha256"]) == 64
    assert got["response_base64"]
    assert got["error"] == ""


def test_wire_query_distinguishes_nxdomain_from_transport_failure():
    port, thread = serve_once(lambda query: response(query, rcode=3, address=""))
    got = PROBE.wire_query("checkout-api.golden-demo.svc.cluster.local", "127.0.0.1", port, 1)
    thread.join(2)
    assert got["rcode"] == 3
    assert got["answer_addresses"] == []
    assert got["response_base64"]
    assert got["error"] == ""

    unused = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    unused.bind(("127.0.0.1", 0))
    closed_port = unused.getsockname()[1]
    unused.close()
    failed = PROBE.wire_query("checkout-api.golden-demo.svc.cluster.local", "127.0.0.1", closed_port, 0.1)
    assert failed["rcode"] == -1
    assert failed["response_base64"] == ""
    assert failed["error"]
    assert failed["transport_error_kind"] == "connection_refused"


def test_wire_query_classifies_udp_timeout_separately():
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(("127.0.0.1", 0))
    try:
        got = PROBE.wire_query(
            "checkout-api.golden-demo.svc.cluster.local",
            "127.0.0.1",
            silent.getsockname()[1],
            0.05,
        )
    finally:
        silent.close()
    assert got["rcode"] == -1
    assert got["response_base64"] == ""
    assert got["transport_error_kind"] == "timeout"
    assert got["error"]


def test_wire_query_rejects_wrong_transaction_id_and_question():
    port, thread = serve_once(lambda query: response(query, wrong_id=True))
    got = PROBE.wire_query("checkout-api.golden-demo.svc.cluster.local", "127.0.0.1", port, 1)
    thread.join(2)
    assert got["rcode"] == -1
    assert got["response_base64"]
    assert "ID/flags mismatch" in got["error"]

    packet = response(PROBE.encode_dns_query("other.golden-demo.test", 7), wrong_id=False)
    try:
        PROBE.parse_dns_response(packet, 7, "checkout-api.golden-demo.svc.cluster.local")
    except ValueError as exc:
        assert "question mismatch" in str(exc)
    else:
        raise AssertionError("accepted a response for a different DNS question")


def test_wire_parser_rejects_unrelated_a_record_owner():
    query = PROBE.encode_dns_query("checkout.golden-demo.svc.cluster.local", 19)
    _, offset = PROBE.decode_name(query, 12)
    packet = bytearray(query[:12])
    struct.pack_into("!H", packet, 0, 19)
    struct.pack_into("!H", packet, 2, 0x8180)
    struct.pack_into("!H", packet, 4, 1)
    struct.pack_into("!H", packet, 6, 1)
    packet.extend(query[12:offset + 4])
    packet.extend(b"\x05other\x00\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04")
    packet.extend(socket.inet_aton("10.96.0.88"))
    try:
        PROBE.parse_dns_response(bytes(packet), 19, "checkout.golden-demo.svc.cluster.local")
    except ValueError as exc:
        assert "owner is outside" in str(exc)
    else:
        raise AssertionError("accepted unrelated A answer owner")


def test_wire_query_rejects_response_from_unconfigured_udp_source():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def worker():
        query, peer = server.recvfrom(4096)
        rogue = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            rogue.bind(("127.0.0.1", 0))
            rogue.sendto(response(query), peer)
        finally:
            rogue.close()
            server.close()

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    got = PROBE.wire_query("checkout-api.golden-demo.svc.cluster.local", "127.0.0.1", port, 0.1)
    thread.join(2)
    assert got["rcode"] == -1
    assert got["response_base64"] == ""
    assert got["error"]


def encode_name(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"


def cname_response(query, target, *, include_a=False, rcode=0):
    ident, _, _, _, _, _ = struct.unpack("!6H", query[:12])
    _, offset = PROBE.decode_name(query, 12)
    question_end = offset + 4
    packet = bytearray(query[:12])
    struct.pack_into("!H", packet, 0, ident)
    struct.pack_into("!H", packet, 2, 0x8180 | rcode)
    count = 2 if include_a else 1
    struct.pack_into("!H", packet, 6, count)
    packet.extend(query[12:question_end])
    target_wire = encode_name(target)
    packet.extend(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x05")
    packet.extend(struct.pack("!H", len(target_wire)))
    packet.extend(target_wire)
    if include_a:
        packet.extend(target_wire)
        packet.extend(b"\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04")
        packet.extend(socket.inet_aton("10.96.0.88"))
    return bytes(packet)


def test_wire_query_preserves_cname_only_and_cname_to_a_chain():
    host = "checkout-api.golden-demo.svc.cluster.local"
    target = "checkout-origin.golden-demo.svc.cluster.local"
    for include_a, expected_count in ((False, 1), (True, 2)):
        port, thread = serve_once(lambda query: cname_response(query, target, include_a=include_a))
        got = PROBE.wire_query(host, "127.0.0.1", port, 1)
        thread.join(2)
        assert got["answer_metadata_version"] == "dns-answer/v1"
        assert got["answer_count"] == expected_count
        assert got["cname_chain"] == [target]
        assert got["answer_records"][0] == {
            "owner": host, "type": 5, "class": 1, "target": target
        }
        if include_a:
            assert got["answer_addresses"] == ["10.96.0.88"]
            assert got["answer_records"][1] == {
                "owner": target, "type": 1, "class": 1, "address": "10.96.0.88"
            }
        else:
            assert got["answer_addresses"] == []


def test_wire_parser_rejects_nxdomain_or_servfail_with_a_answer():
    host = "checkout-api.golden-demo.svc.cluster.local"
    for rcode in (2, 3):
        port, thread = serve_once(lambda query: response(query, rcode=rcode, address="10.96.0.88"))
        got = PROBE.wire_query(host, "127.0.0.1", port, 1)
        thread.join(2)
        assert got["rcode"] == -1
        assert got["response_base64"]
        assert "contradictory A answer" in got["error"]


def test_wire_query_rejects_oversized_datagram_with_valid_prefix():
    host = "checkout-api.golden-demo.svc.cluster.local"

    def sized_response(query, extra):
        packet = bytearray(response(query))
        # Make the first 4096 bytes a structurally valid DNS response with an
        # opaque additional RR; the extra byte must not be silently discarded.
        struct.pack_into("!H", packet, 10, 1)
        length = 4096 - len(packet) - 11
        packet.extend(b"\0" + struct.pack("!HHIH", 65280, 1, 0, length))
        packet.extend(bytes(length))
        assert len(packet) == 4096
        return bytes(packet) + bytes(extra)

    for extra in (0, 1, 4096):
        port, thread = serve_once(lambda query: sized_response(query, extra))
        got = PROBE.wire_query(host, "127.0.0.1", port, 1)
        thread.join(2)
        assert not got["transport_error_kind"]
        if extra == 0:
            assert got["rcode"] == 0
            assert got["answer_addresses"] == ["10.96.0.88"]
            assert got["error"] == ""
        else:
            assert got["rcode"] == -1
            assert got["answer_addresses"] == []
            assert "size outside bounds" in got["error"]


def test_wire_query_preserves_duplicate_a_records_but_normalizes_addresses():
    host = "checkout-api.golden-demo.svc.cluster.local"

    def duplicate(query):
        packet = bytearray(response(query))
        struct.pack_into("!H", packet, 6, 2)
        packet.extend(packet[-16:])
        return bytes(packet)

    port, thread = serve_once(duplicate)
    got = PROBE.wire_query(host, "127.0.0.1", port, 1)
    thread.join(2)
    assert got["error"] == ""
    assert got["answer_count"] == 2
    assert len(got["answer_records"]) == 2
    assert got["answer_records"][0] == got["answer_records"][1]
    assert got["answer_addresses"] == ["10.96.0.88"]


def test_wire_parser_cname_conflicts_and_hop_limit():
    host = "checkout-api.golden-demo.svc.cluster.local"
    query = PROBE.encode_dns_query(host, 9)

    def parse(edges):
        packet = bytearray(query)
        struct.pack_into("!H", packet, 2, 0x8180)
        struct.pack_into("!H", packet, 6, len(edges))
        for owner, target in edges:
            data = encode_name(target)
            packet.extend(encode_name(owner) + struct.pack("!HHIH", 5, 1, 0, len(data)) + data)
        return PROBE.parse_dns_response(bytes(packet), 9, host)

    chain = [host] + [f"hop-{i}.test" for i in range(1, 18)]
    edges = list(zip(chain, chain[1:]))
    result = parse(edges[:16])
    assert result[2] == 16
    assert result[4] == chain[1:17]
    for bad, message in (
        (edges, "hop limit"),
        ([(host, "one.test"), (host, "two.test")], "conflicting CNAME"),
        ([(host, "one.test"), ("one.test", host)], "loop"),
        ([(host, "one.test"), ("other.test", "two.test")], "outside the pinned query chain"),
    ):
        try:
            parse(bad)
        except ValueError as exc:
            assert message in str(exc)
        else:
            raise AssertionError(f"accepted invalid CNAME graph: {message}")
