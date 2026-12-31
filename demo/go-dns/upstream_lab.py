#!/usr/bin/env python3
"""Actual loopback UDP forwarding and HTTP controls; no Kubernetes or external DNS."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import queue
import socket
import struct
import threading

import probe
from upstream_witness import ADDRESS, BODY, HOST, PHASES, require


def encoded(raw):
    return base64.b64encode(raw).decode("ascii")


def udp_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    sock.bind((ADDRESS, 0))
    return sock


def receive(sock):
    raw = sock.recv(probe.MAX_PACKET_BYTES + 1)
    require(12 <= len(raw) <= probe.MAX_PACKET_BYTES, "invalid upstream datagram")
    return raw


def require_query(raw):
    require(12 <= len(raw) <= probe.MAX_PACKET_BYTES, "invalid query size")
    ident = struct.unpack("!H", raw[:2])[0]
    require(raw == probe.encode_dns_query(HOST, ident), "unexpected question")
    return ident


def serve_upstream(sock, controls):
    rows = []
    for phase in PHASES:
        # An explicit lab-admin control, not a phase inferred by the caller.
        mode = controls.get(timeout=3)
        require(mode in ("a", "nxdomain"), "invalid upstream control")
        query, peer = sock.recvfrom(probe.MAX_PACKET_BYTES + 1)
        ident = require_query(query)
        good = mode == "a"
        response = struct.pack("!6H", ident, 0x8180 if good else 0x8183, 1, int(good), 0, 0)
        response += query[12:]
        if good:
            response += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + socket.inet_aton(ADDRESS)
        sock.sendto(response, peer)
        rows.append({"phase": phase, "mode": mode, "peer": list(peer),
                     "query": encoded(query), "response": encoded(response)})
    return rows


def serve_forwarder(listener, upstream_socket):
    rows = []
    for phase in PHASES:
        query, peer = listener.recvfrom(probe.MAX_PACKET_BYTES + 1)
        ident = require_query(query)
        upstream_id = ident ^ 0x8000
        forwarded = struct.pack("!H", upstream_id) + query[2:]
        upstream_socket.send(forwarded)
        response = receive(upstream_socket)
        # Connected socket and parser independently reject wrong peer/transaction.
        probe.parse_dns_response(response, upstream_id, HOST)
        reply = query[:2] + response[2:]
        listener.sendto(reply, peer)
        rows.append({
            "phase": phase, "client_peer": list(peer),
            "upstream_peer": list(upstream_socket.getpeername()),
            "client_query": encoded(query), "upstream_query": encoded(forwarded),
            "upstream_response": encoded(response), "client_response": encoded(reply),
        })
    return rows


def http_server(witness):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            status = 200 if self.path == "/healthz" else 404
            payload = BODY if status == 200 else ""
            self.send_response(status)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload.encode("ascii"))
            witness.append({"host": self.headers.get("Host"), "path": self.path,
                            "status": status, "body": payload})

    return HTTPServer((ADDRESS, 0), Handler)


def fetch_http(address, port, host=None):
    require(address == ADDRESS, "HTTP destination must remain loopback")
    connection = http.client.HTTPConnection(address, port, timeout=3)
    try:
        headers = {"Host": host} if host else {}
        connection.request("GET", "/healthz", headers=headers)
        response = connection.getresponse()
        return {"status": response.status, "body": response.read(1024).decode("ascii")}
    finally:
        connection.close()


def capture():
    controls = queue.Queue(maxsize=1)
    clients, http_witness = [], []
    with udp_socket() as upstream, udp_socket() as forwarder, udp_socket() as source:
        source.connect(upstream.getsockname())
        with http_server(http_witness) as http:
            port = http.server_port
            http_thread = threading.Thread(target=http.serve_forever, kwargs={"poll_interval": 0.05})
            http_thread.start()
            try:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    u = pool.submit(serve_upstream, upstream, controls)
                    f = pool.submit(serve_forwarder, forwarder, source)
                    for phase in PHASES:
                        controls.put("nxdomain" if phase == "during" else "a", timeout=3)
                        wire = probe.wire_query(HOST, ADDRESS, forwarder.getsockname()[1], timeout=3)
                        direct = fetch_http(ADDRESS, port)
                        resolved = {"status": 0, "body": ""}
                        if wire["rcode"] == 0 and wire["answer_addresses"] == [ADDRESS]:
                            resolved = fetch_http(wire["answer_addresses"][0], port, HOST)
                        clients.append({"phase": phase, "caller_pid": os.getpid(), "wire": wire,
                                        "direct_http": direct, "resolved_http": resolved})
                    upstream_rows, forward_rows = u.result(timeout=4), f.result(timeout=4)
            finally:
                http.shutdown()
                http_thread.join(timeout=4)
            return {
                "schema_version": "sre.loopback-upstream-dns/v1",
                "caller_pid": os.getpid(),
                "endpoints": {
                    "upstream": list(upstream.getsockname()),
                    "forwarder": list(forwarder.getsockname()),
                    "forwarder_source": list(source.getsockname()),
                    "http": list(http.server_address),
                },
                "client": clients, "forwarder": forward_rows, "upstream": upstream_rows,
                "http": http_witness,
            }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    proof = capture()
    with args.out.open("x", encoding="utf-8") as stream:
        json.dump(proof, stream, sort_keys=True, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
