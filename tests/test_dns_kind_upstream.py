"""Contract fixtures are synthetic; node socket tests are real, not Kubernetes."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demo/go-dns"))
try:
    import kind_upstream_node as node
    import kind_upstream_spec as spec
    import kind_upstream_witness as witness
    import run_kind_upstream as runner
    import probe
finally:
    sys.path.pop(0)

SERVICE = "10.96.12.34"
IPS = {name: f"10.244.0.{index+10}" for index, name in enumerate(spec.PODS)}


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def fixture():
    """A deterministic schema fixture, NOT a capture of a running cluster."""
    pods = []
    for name in spec.PODS:
        pod = spec.lab_pod(name, SERVICE)
        pod["metadata"]["uid"] = f"pod-{name}"
        pod["status"] = {
            "phase": "Running", "podIP": IPS[name],
            "containerStatuses": [{"name": "lab", "ready": True, "restartCount": 0,
                                   "containerID": f"containerd://{name}", "imageID": f"image-{name}",
                                   "state": {"running": {"startedAt": "2026-12-04T00:00:00Z"}}}],
        }
        pods.append(pod)
    snapshot = {"kind": "List", "items": pods}
    svc = spec.service()
    svc["metadata"]["uid"] = "http-service"
    svc["spec"].update(clusterIP=SERVICE, type="ClusterIP")
    cfg = spec.configmap("forwarder-config", {"Corefile": spec.corefile(IPS["upstream"])})
    cfg["metadata"].update(uid="config", resourceVersion="123")
    scripts = spec.configmap("scripts", {name: (witness.HERE / name).read_text() for name in spec.SCRIPTS})
    scripts["metadata"]["uid"] = "scripts-123"
    proof = {"schema_version": "sre.kind-upstream-dns/v1", "phases": [], "scripts_config": scripts}
    upstream, http = [], []
    ok = {"status": 200, "body": spec.BODY}
    for i, phase in enumerate(spec.PHASES):
        good = phase != "during"
        # Independently construct ground-truth packets for the synthetic fixture.
        query = probe.encode_dns_query(spec.HOST, 101 + i)
        response = struct.pack("!6H", 101+i, 0x8180 if good else 0x8183, 1, int(good), 0, 0)
        response += query[12:]
        if good:
            response += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + socket.inet_aton(SERVICE)
        # Simulate a forwarder that rewrites IDs; the contract also accepts preserved IDs.
        upstream_query = struct.pack("!H", 201+i) + query[2:]
        upstream_response = upstream_query[:2] + response[2:]
        upstream.append({"phase": phase, "peer": [IPS["forwarder"], 45000+i],
                         "query": b64(upstream_query), "response": b64(upstream_response)})
        wire = {
            "schema_version": "sre.dns-wire/v1", "server": IPS["forwarder"],
            "server_port": spec.DNS_PORT, "query_id": 101+i, "query_name": spec.HOST, "query_type": "A",
            "rcode": 0 if good else 3, "answer_addresses": [SERVICE] if good else [],
            "response_sha256": hashlib.sha256(response).hexdigest(), "response_base64": b64(response),
            "error": "", "transport_error_kind": "", "answer_metadata_version": "dns-answer/v1",
            "answer_count": int(good), "answer_records": [
                {"owner": spec.HOST, "type": 1, "class": 1, "address": SERVICE}] if good else [],
            "cname_chain": [],
        }
        client = {"phase": phase, "wire": wire, "direct_http": dict(ok),
                  "resolved_http": dict(ok) if good else {"status": 0, "body": ""}}
        proof["phases"].append({"phase": phase, "pods_before": copy.deepcopy(snapshot),
                                "pods_after": copy.deepcopy(snapshot), "service": copy.deepcopy(svc),
                                "forwarder_config": copy.deepcopy(cfg), "client": client})
        http.append({"phase": phase, "peer": IPS["client"], "host": f"{SERVICE}:{spec.HTTP_PORT}",
                     "path": "/healthz", **ok})
        if good:
            http.append({"phase": phase, "peer": IPS["client"], "host": spec.HOST,
                         "path": "/healthz", **ok})
    proof["upstream_log"] = "".join(json.dumps(row) + "\n" for row in upstream)
    proof["http_log"] = "".join(json.dumps(row) + "\n" for row in http)
    return proof


class KindContractTests(unittest.TestCase):
    def test_contract_is_not_live_attestation(self):
        result = witness.review(fixture())
        self.assertEqual(result["verdict"], "MATCHED_KIND_UPSTREAM_DNS_EVIDENCE")
        self.assertEqual(result["client_rcodes"], [0, 3, 0])
        self.assertEqual(result["direct_http_statuses"], [200, 200, 200])
        self.assertEqual(result["resolved_http_statuses"], [200, 0, 200])
        for flag in ("live_kind_verified", "source_authenticated",
                     "production_causality_verified", "execution_authorized"):
            self.assertIs(result[flag], False)

    def test_accepts_preserved_upstream_transaction(self):
        proof = fixture()
        rows = [json.loads(line) for line in proof["upstream_log"].splitlines()]
        for phase, row in zip(proof["phases"], rows):
            wire = phase["client"]["wire"]
            row["query"] = b64(probe.encode_dns_query(spec.HOST, wire["query_id"]))
            row["response"] = wire["response_base64"]
        proof["upstream_log"] = "\n".join(map(json.dumps, rows))
        self.assertEqual(witness.review(proof)["client_rcodes"], [0, 3, 0])

    def test_mutations_fail_closed(self):
        for mutation in (
            lambda p: p["phases"].pop(),
            lambda p: p["phases"].reverse(),
            lambda p: p["phases"][1]["pods_after"]["items"][0]["metadata"].update(uid="replacement"),
            lambda p: p["phases"][1]["pods_after"]["items"][0]["status"]["containerStatuses"][0].update(restartCount=1),
            lambda p: p["phases"][2]["pods_after"]["items"][1]["status"]["containerStatuses"][0].update(containerID="changed"),
            lambda p: p["phases"][0]["pods_before"]["items"][0]["spec"].update(automountServiceAccountToken=True),
            lambda p: p["phases"][1]["forwarder_config"]["data"].update(Corefile="forward . 8.8.8.8"),
            lambda p: p["phases"][1]["forwarder_config"]["metadata"].update(resourceVersion="456"),
            lambda p: p["phases"][1]["forwarder_config"].update(immutable=False),
            lambda p: p["scripts_config"]["data"].update({"probe.py": "forged"}),
            lambda p: p["phases"][1]["service"]["metadata"].update(uid="replacement"),
            lambda p: p["phases"][1]["client"]["wire"].update(server=IPS["upstream"]),
            lambda p: p["phases"][1]["client"]["wire"].update(rcode=0),
            lambda p: p["phases"][1]["client"]["direct_http"].update(status=503),
            lambda p: p["phases"][1]["client"].update(resolved_http={"status": 200, "body": spec.BODY}),
            lambda p: p.update(upstream_log=p["upstream_log"].replace(IPS["forwarder"], IPS["client"])),
            lambda p: p.update(upstream_log=p["upstream_log"] + p["upstream_log"]),
            lambda p: p.update(http_log=p["http_log"].replace(IPS["client"], IPS["forwarder"])),
            lambda p: p.update(http_log="\n".join(p["http_log"].splitlines()[:-1])),
        ):
            with self.subTest(mutation=mutation):
                proof = fixture()
                mutation(proof)
                with self.assertRaises(ValueError):
                    witness.review(proof)

    def test_forged_raw_upstream_packet_is_rejected(self):
        proof = fixture()
        rows = [json.loads(line) for line in proof["upstream_log"].splitlines()]
        rows[1]["response"] = rows[0]["response"]
        proof["upstream_log"] = "\n".join(map(json.dumps, rows))
        with self.assertRaises(ValueError):
            witness.review(proof)

    def test_cli_receipt_hash_and_failed_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "proof.json"
            path.write_text(json.dumps(fixture()), encoding="utf-8")
            actual = witness.review_file(path)
            self.assertEqual(actual["proof_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            path.write_text('{"schema_version":"a","schema_version":"b"}', encoding="utf-8")
            result = subprocess.run([sys.executable, str(Path(witness.__file__)), "--proof", str(path)],
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 3)
            self.assertEqual(result.stdout, "")
            self.assertIn("UNKNOWN:", result.stderr)


class NodeTests(unittest.TestCase):
    def test_actual_upstream_udp_and_atomic_phase_control(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as caller:
            mode = Path(directory) / "phase"
            server.bind(("127.0.0.1", 0))
            server.settimeout(2)
            caller.settimeout(2)
            for index, phase in enumerate(spec.PHASES):
                node.set_phase(phase, mode)
                query = probe.encode_dns_query(spec.HOST, index)
                caller.sendto(query, server.getsockname())
                observed = node.exchange(server, SERVICE, mode)
                raw, peer = caller.recvfrom(4096)
                self.assertEqual(peer, server.getsockname())
                self.assertEqual(observed["response"], b64(raw))
                self.assertEqual(observed["query"], b64(query))
                self.assertEqual(observed["phase"], phase)
                self.assertEqual(probe.parse_dns_response(raw, index, spec.HOST)[:2],
                                 (3, []) if phase == "during" else (0, [SERVICE]))
            with self.assertRaises(ValueError):
                node.set_phase("other", mode)
            self.assertEqual(mode.read_text(), "after")

    def test_actual_http_server_witness(self):
        output = StringIO()
        with node.http_server(("127.0.0.1", 0)) as server, redirect_stdout(output):
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                result = node.fetch("127.0.0.1", "before", spec.HOST, server.server_port)
            finally:
                server.shutdown()
                thread.join(timeout=2)
            self.assertEqual(result, {"status": 200, "body": spec.BODY})
            self.assertEqual(json.loads(output.getvalue()), {
                "phase": "before", "peer": "127.0.0.1", "host": spec.HOST,
                "path": "/healthz", "status": 200, "body": spec.BODY})

    def test_capture_orchestration_uses_scoped_kubeconfig_and_fixed_pods(self):
        expected = fixture()
        commands = []
        creates = []
        active = []
        snapshots = iter(row[key] for row in expected["phases"] for key in ("pods_before", "pods_after"))
        baseline = expected["phases"][0]

        def fake(command, **kwargs):
            self.assertEqual(command[:5], ["kubectl", "--kubeconfig", "/tmp/lab-only-kubeconfig",
                                          "--namespace", spec.NAMESPACE])
            args = command[5:]
            commands.append(args)
            result = ""
            if args == ["create", "-f", "-"]:
                creates.append(json.loads(kwargs["input"]))
            elif args[:2] == ["get", "pod"]:
                result = json.dumps(next(p for p in baseline["pods_before"]["items"]
                                         if p["metadata"]["name"] == args[2]))
            elif args[:2] == ["get", "service"]:
                result = json.dumps(baseline["service"])
            elif args[:2] == ["get", "configmap"]:
                result = json.dumps(expected["scripts_config"] if args[2] == "scripts"
                                    else baseline["forwarder_config"])
            elif args[:2] == ["get", "pods"]:
                result = json.dumps(next(snapshots))
            elif args[0] == "exec":
                if args[1] == "upstream":
                    self.assertEqual(args[2:-1], ["-c", "lab", "--", "python",
                                                  "/lab/kind_upstream_node.py", "set-phase"])
                    active.append(args[-1])
                else:
                    self.assertEqual(args[1:], ["client", "-c", "lab", "--", "python",
                                                "/lab/kind_upstream_node.py", "client",
                                                active[-1], IPS["forwarder"], SERVICE])
                    result = json.dumps(next(row["client"] for row in expected["phases"]
                                             if row["phase"] == active[-1]))
            elif args[0] == "logs":
                result = expected[f"{args[1]}_log"]
            else:
                self.assertTrue(args[0] == "wait" or args == ["create", "namespace", spec.NAMESPACE])
            return subprocess.CompletedProcess(command, 0, stdout=result)

        with patch.object(runner.subprocess, "run", side_effect=fake):
            result = runner.capture("/tmp/lab-only-kubeconfig")
        self.assertEqual(result, expected)
        self.assertEqual(active, list(spec.PHASES))
        self.assertEqual([(obj["kind"], obj["metadata"]["name"]) for obj in creates],
                         [("ConfigMap", "scripts"), ("Pod", "http"), ("Service", "http"),
                          ("Pod", "upstream"), ("ConfigMap", "forwarder-config"),
                          ("Pod", "forwarder"), ("Pod", "client")])
        self.assertEqual(creates[4]["data"]["Corefile"], spec.corefile(IPS["upstream"]))
        self.assertTrue(all(args[0] in {"create", "get", "wait", "exec", "logs"} for args in commands))
        self.assertEqual(witness.review(result)["client_rcodes"], [0, 3, 0])

    def test_existing_namespace_stops_before_creating_other_resources(self):
        with patch.object(runner.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "kubectl")) as command:
            with self.assertRaises(subprocess.CalledProcessError):
                runner.capture("/tmp/lab-only-kubeconfig")
            self.assertEqual(command.call_count, 1)
            self.assertEqual(command.call_args.args[0],
                             ["kubectl", "--kubeconfig", "/tmp/lab-only-kubeconfig",
                              "--namespace", spec.NAMESPACE, "create", "namespace", spec.NAMESPACE])


if __name__ == "__main__":
    unittest.main()
