import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import exposure_check as ec  # noqa: E402
import hunt  # noqa: E402
import v8_regression as v8r  # noqa: E402


class V8RegressionTests(unittest.TestCase):
    def test_classify(self):
        fail = "mjsunit.js:418: Failure: expected <false> found <true>\n    at tests/regress-crbug-542403045.js {}:1"
        self.assertEqual(v8r.classify(1, fail.format(34)), "INVARIANT-BROKEN")
        self.assertEqual(v8r.classify(1, fail.format(84)), "INVARIANT-HELD")  # later assertOptimized, JIT off
        self.assertEqual(v8r.classify(1, fail.format(10)), "OTHER-FAILURE")
        self.assertEqual(v8r.classify(1, "crash with no stack"), "OTHER-FAILURE")
        self.assertEqual(v8r.classify(0, ""), "PASS")


class ExposureTests(unittest.TestCase):
    def test_chrome_boundaries(self):
        self.assertEqual(ec.check_chrome("152.0.7977.81"), {"CVE-2026-85046": "EXPOSED", "CVE-2026-87491": "EXPOSED"})
        self.assertEqual(ec.check_chrome("152.0.7977.82"), {"CVE-2026-85046": "patched", "CVE-2026-87491": "EXPOSED"})
        self.assertEqual(ec.check_chrome("153.0.8010.36"), {"CVE-2026-85046": "patched", "CVE-2026-87491": "patched"})
        # Numeric, not string, compare: 152.0.10000.0 > 152.0.7977.82
        self.assertEqual(ec.check_chrome("152.0.10000.0")["CVE-2026-85046"], "patched")

    def test_windows_boundaries(self):
        self.assertEqual(ec.check_windows("10.0.19045.7724")["CVE-2026-85880"], "EXPOSED")
        self.assertEqual(ec.check_windows("10.0.19045.7725")["CVE-2026-85880"], "patched")
        self.assertEqual(ec.check_windows("10.0.17763.9245")["CVE-2026-85880"], "patched")
        self.assertEqual(ec.check_windows("10.0.22000.2000")["CVE-2026-85880"], "EXPOSED-UNSUPPORTED")
        self.assertEqual(ec.check_windows("10.0.26200.1000")["CVE-2026-85880"], "not-listed-by-MSRC")


class HuntTests(unittest.TestCase):
    def setUp(self):
        self.findings = hunt.hunt(hunt.load(os.path.join(ROOT, "fixtures", "sysmon-synthetic.ndjson")))

    def rules_on(self, host):
        return sorted({f["rule"] for f in self.findings if f["host"] == host})

    def test_malicious_host_hits_every_rule_and_chain(self):
        self.assertEqual(self.rules_on("LAB-WIN10-01"), ["BM-01", "BM-02", "BM-03", "BM-04", "BM-05", "BM-CHAIN"])

    def test_benign_host_is_quiet(self):
        # Native-messaging cmd.exe, Chrome writing its own Secure Preferences, renderer child: all benign.
        self.assertEqual(self.rules_on("LAB-WIN11-02"), [])


if __name__ == "__main__":
    unittest.main()
