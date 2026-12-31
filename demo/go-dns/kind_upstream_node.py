"""Lab-only processes. No Kubernetes API access or credentials."""
import argparse
import base64
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import socket
import struct

import probe
from kind_upstream_spec import BODY, DNS_PORT, HOST, HTTP_PORT, MODE_FILE, PHASES, UPSTREAM_PORT


def emit(row):
    print(json.dumps(row, sort_keys=True), flush=True)


def set_phase(phase, mode_file=Path(MODE_FILE)):
    if phase not in PHASES:
        raise ValueError("invalid phase")
    temporary = mode_file.with_suffix(".new")
    temporary.write_text(phase, encoding="ascii")
    temporary.replace(mode_file)


def answer(query, phase, http_ip):
    query_id = struct.unpack("!H", query[:2])[0]
    if query != probe.encode_dns_query(HOST, query_id) or phase not in PHASES:
        raise ValueError("invalid upstream question or phase")
    good = phase != "during"
    response = struct.pack("!6H", query_id, 0x8180 if good else 0x8183, 1, int(good), 0, 0)
    response += query[12:]
    if good:
        response += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + socket.inet_aton(http_ip)
    return response


def exchange(sock, http_ip, mode_file=Path(MODE_FILE)):
    raw, peer = sock.recvfrom(probe.MAX_PACKET_BYTES + 1)
    phase = mode_file.read_text(encoding="ascii")
    response = answer(raw, phase, http_ip)
    sock.sendto(response, peer)
    return {"phase": phase, "peer": list(peer),
            "query": base64.b64encode(raw).decode("ascii"),
            "response": base64.b64encode(response).decode("ascii")}


def upstream(http_ip):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", UPSTREAM_PORT))
        set_phase("before")
        while True:
            emit(exchange(sock, http_ip))


def http_server(address=("0.0.0.0", HTTP_PORT)):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            phase = self.headers.get("X-Lab-Phase")
            status = 200 if self.path == "/healthz" and phase in PHASES else 404
            body = BODY if status == 200 else ""
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode("ascii"))
            emit({"phase": phase, "peer": self.client_address[0],
                  "host": self.headers.get("Host"), "path": self.path,
                  "status": status, "body": body})

    return HTTPServer(address, Handler)


def fetch(address, phase, host, port=HTTP_PORT):
    connection = http.client.HTTPConnection(address, port, timeout=5)
    try:
        connection.request("GET", "/healthz", headers={"Host": host, "X-Lab-Phase": phase})
        response = connection.getresponse()
        return {"status": response.status, "body": response.read(1024).decode("ascii")}
    finally:
        connection.close()


def client(phase, forwarder_ip, http_ip):
    wire = probe.wire_query(HOST, forwarder_ip, DNS_PORT, timeout=5)
    direct = fetch(http_ip, phase, f"{http_ip}:{HTTP_PORT}")
    resolved = {"status": 0, "body": ""}
    # The name-dependent path consumes the actual UDP answer, never a fallback.
    if wire["rcode"] == 0 and wire["answer_addresses"] == [http_ip]:
        resolved = fetch(wire["answer_addresses"][0], phase, HOST)
    return {"phase": phase, "wire": wire, "direct_http": direct, "resolved_http": resolved}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("http")
    dns = sub.add_parser("upstream")
    dns.add_argument("http_ip")
    control = sub.add_parser("set-phase")
    control.add_argument("phase", choices=PHASES)
    caller = sub.add_parser("client")
    caller.add_argument("phase", choices=PHASES)
    caller.add_argument("forwarder_ip")
    caller.add_argument("http_ip")
    args = parser.parse_args()
    if args.command == "upstream":
        upstream(args.http_ip)
    elif args.command == "http":
        with http_server() as server:
            server.serve_forever()
    elif args.command == "set-phase":
        set_phase(args.phase)
    else:
        emit(client(args.phase, args.forwarder_ip, args.http_ip))


if __name__ == "__main__":
    main()
