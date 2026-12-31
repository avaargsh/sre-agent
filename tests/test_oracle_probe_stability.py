"""Bounded unscored convergence; no test sample is deleted or reused."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]
HELPER=ROOT/'demo/go-oracle/probe-stability.sh'


class ProbeStabilityTests(unittest.TestCase):
    def execute(self, patterns, expected=200):
        with tempfile.TemporaryDirectory() as tmp:
            script=r"""
set -euo pipefail
source "$1"
dir=$2; expected=$3; shift 3
patterns=("$@"); index=0
probe() {
  local p="${patterns[$index]:-0,0,0}"
  index=$((index+1))
  tr ',' '\n' <<<"$p" > "$1/$2-probes.txt"
}
sleep() { :; }
stable_probe "$dir" before "$expected"
"""
            result=subprocess.run(['bash','-c',script,'_',str(HELPER),tmp,str(expected),*patterns],
                                  text=True,capture_output=True)
            files={p.name:p.read_text() for p in pathlib.Path(tmp).glob('*.txt')}
            return result,files

    def test_transient_and_consecutive_stability_with_all_attempts_retained(self):
        result,files=self.execute(['0,200,200','200,200,200','0,200,200','200,200,200','200,200,200'])
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(len(files),5)
        self.assertIn('0\n200\n200\n',files.values())
        self.assertTrue(all('preflight' in p for p in files))
        self.assertNotIn('before-probes.txt',files)

    def test_unstable_or_malformed_fails_closed_without_scoring(self):
        for patterns in (['200,200,200','0,200,200']*5,['bad,200,200']):
            result,files=self.execute(patterns)
            self.assertNotEqual(result.returncode,0)
            self.assertNotIn('before-probes.txt',files)
            self.assertTrue(files)

    def test_misroute_stability_uses_real_failure_codes(self):
        result,files=self.execute(['200,0,0','0,0,0','0,0,0'],0)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(len(files),3)
