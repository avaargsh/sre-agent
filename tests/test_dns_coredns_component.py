"""Opt-in actual upstream CoreDNS process; never a Kind or Kubernetes test."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demo/go-dns"))
try:
    import coredns_component as component
finally:
    sys.path.pop(0)


class PinTests(unittest.TestCase):
    def test_pin_mismatch_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "not-a-real-executable"
            binary.write_bytes(b"untrusted")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                component.capture(binary, "0"*64)
            with self.assertRaisesRegex(ValueError, "independent binary"):
                component.capture(binary, "not-a-pin")


@unittest.skipUnless(os.environ.get("SRE_COREDNS_COMPONENT_BIN"), "set independently pinned CoreDNS binary")
class RealCoreDNSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pin = os.environ["SRE_COREDNS_COMPONENT_SHA256"]
        cls.proof = component.capture(os.environ["SRE_COREDNS_COMPONENT_BIN"], cls.pin)

    def test_real_process_recovery(self):
        result = component.review(self.proof, self.pin)
        self.assertEqual(result["verdict"], "MATCHED_COREDNS_LOOPBACK_EVIDENCE")
        self.assertEqual(result["client_rcodes"], [0, 3, 0])
        self.assertEqual(result["direct_http_statuses"], [200, 200, 200])
        self.assertEqual(result["resolved_http_statuses"], [200, 0, 200])
        for flag in ("live_kind_verified", "source_authenticated", "training_admission_authorized",
                     "production_causality_verified", "execution_authorized"):
            self.assertIs(result[flag], False)

    def test_actual_witness_mutations_rejected(self):
        for mutation in (
            lambda p: p.update(binary_sha256="0"*64),
            lambda p: p.update(corefile=".:53 { forward . 8.8.8.8 }"),
            lambda p: p.update(coredns_log="CoreDNS-1.11.3"),
            lambda p: p["client"].reverse(),
            lambda p: p["upstream"].pop(),
            lambda p: p["upstream"][1].update(response=p["upstream"][0]["response"]),
            lambda p: p["upstream"][1].update(peer=["10.0.0.1", 2000]),
            lambda p: p["client"][1]["wire"].update(rcode=0),
            lambda p: p["client"][1]["direct_http"].update(status=503),
            lambda p: p["client"][1].update(resolved_http=p["client"][0]["resolved_http"]),
            lambda p: p.update(http="\n".join(p["http"].splitlines()[:-1])),
            lambda p: p.update(live_kind_verified=True),
        ):
            with self.subTest(mutation=mutation):
                bad = copy.deepcopy(self.proof)
                mutation(bad)
                with self.assertRaises(ValueError):
                    component.review(bad, self.pin)


if __name__ == "__main__":
    unittest.main()
