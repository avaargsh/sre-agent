"""Real loopback producer and independent witness replay, not a Kind lab."""
import base64
import copy
import hashlib
import json
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demo/go-dns"))
try:
    import upstream_lab
    import upstream_witness
finally:
    sys.path.pop(0)


class UpstreamLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = upstream_lab.capture()

    def test_actual_dns_and_http_recovery(self):
        verdict = upstream_witness.review(self.proof)
        self.assertEqual(verdict["verdict"], "MATCHED_LOOPBACK_UPSTREAM_DNS_RECOVERY")
        self.assertEqual(verdict["client_rcodes"], [0, 3, 0])
        self.assertEqual(verdict["direct_http_statuses"], [200, 200, 200])
        self.assertEqual(verdict["resolved_http_statuses"], [200, 0, 200])
        self.assertFalse(verdict["live_kind_verified"])
        self.assertFalse(verdict["production_causality_verified"])

    def test_rejects_wrong_upstream_witness_and_rewritten_packet(self):
        bad = copy.deepcopy(self.proof)
        bad["upstream"][1]["response"] = bad["upstream"][0]["response"]
        with self.assertRaises(ValueError):
            upstream_witness.review(bad)
        bad = copy.deepcopy(self.proof)
        wire = bad["client"][1]["wire"]
        response = base64.b64decode(wire["response_base64"])
        response = response[:3] + bytes([response[3] ^ 1]) + response[4:]
        wire["response_base64"] = base64.b64encode(response).decode()
        wire["response_sha256"] = hashlib.sha256(response).hexdigest()
        wire["rcode"] ^= 1
        with self.assertRaises(ValueError):
            upstream_witness.review(bad)

    def test_rejects_reordered_missing_and_detached_witness(self):
        for adjust in (
            lambda p: p["client"].reverse(),
            lambda p: p["upstream"].pop(),
            lambda p: p["forwarder"][1].update(upstream_peer=["127.0.0.1", 1]),
            lambda p: p["client"][1].update(caller_pid=-1),
            lambda p: p["forwarder"][1].update(upstream_query=p["forwarder"][1]["client_query"]),
        ):
            with self.subTest(adjust=adjust):
                bad = copy.deepcopy(self.proof)
                adjust(bad)
                with self.assertRaises(ValueError):
                    upstream_witness.review(bad)

    def test_rejects_missing_http_control_and_false_recovery(self):
        for adjust in (
            lambda p: p["client"][1]["direct_http"].update(status=503),
            lambda p: p["client"][1].update(resolved_http=p["client"][0]["resolved_http"]),
            lambda p: p["http"].pop(),
            lambda p: p["client"][2].update(wire=p["client"][1]["wire"]),
            lambda p: p["client"][1]["resolved_http"].update(status=False),
            lambda p: p["client"][0]["wire"].update(rcode=False),
        ):
            with self.subTest(adjust=adjust):
                bad = copy.deepcopy(self.proof)
                adjust(bad)
                with self.assertRaises(ValueError):
                    upstream_witness.review(bad)

    def test_frozen_proof_replay_binds_source_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proof.json"
            path.write_text(json.dumps(self.proof), encoding="utf-8")
            first = upstream_witness.review_file(path)
            self.assertEqual(first["proof_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(first, upstream_witness.review_file(path))
            path.write_text('{"schema_version":"a","schema_version":"b"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                upstream_witness.review_file(path)
            result = subprocess.run(
                [sys.executable, str(Path(upstream_witness.__file__)), "--proof", str(path)],
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(result.returncode, 3)
            self.assertEqual(result.stdout, "")
            self.assertIn("UNKNOWN", result.stderr)


if __name__ == "__main__":
    unittest.main()
