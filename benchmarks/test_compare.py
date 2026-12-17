"""Regression checks for compare.py, run with python3 benchmarks/test_compare.py."""
import contextlib
import io
import unittest
from unittest.mock import patch

import compare


class ComparisonTests(unittest.TestCase):
    result = (" 100 - simple test.....................   0.000s\n"
              "       TOTAL...........................   0.000s\n")

    def test_incomplete_speedtest(self):
        for out in ("", self.result.splitlines()[0], self.result + self.result,
                    self.result.replace("0.000s", "SQL error")):
            with self.assertRaises(RuntimeError):
                compare.parse_speedtest(out, "test", False)
        with self.assertRaises(RuntimeError):
            compare.parse_speedtest(self.result, "test", True)

    @patch.object(compare, "ST1_TESTSETS", ["main"])
    def test_verify_separate_from_timings(self):
        verified = self.result.replace("0.000s", "9.999s") + "Verification Hash: 0 abcdef\n"
        output = io.StringIO()
        with patch.object(compare, "run", side_effect=[verified] * 2 + [self.result] * 4), \
                contextlib.redirect_stdout(output):
            compare.suite_speedtest1("build", 2, 100, True)
        self.assertIn("below timer resolution", output.getvalue())
        self.assertIn("**0.0**", output.getvalue())

    @patch.object(compare, "ST1_TESTSETS", ["main"])
    def test_require_all_cases_and_matching_hash(self):
        for second, verify in [(self.result.replace("100", "110"), False),
                               (self.result + "Verification Hash: 1 00\n", True)]:
            first = self.result + "Verification Hash: 1 ff\n"
            with patch.object(compare, "run", side_effect=[first, second]), \
                    contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                compare.suite_speedtest1("build", 1, 100, verify)

    @patch.object(compare, "ST1_TESTSETS", ["main"])
    def test_build_comparison_verifies_then_alternates(self):
        verified = self.result + "Verification Hash: 1 abcdef\n"
        output = io.StringIO()
        with patch.object(compare, "run", side_effect=[verified] * 2 + [self.result] * 4) as run, \
                contextlib.redirect_stdout(output):
            compare.suite_speedtest1("new", 2, 100, False, "old")
        cmds = [c.args[0] for c in run.call_args_list]
        self.assertEqual([c[0] for c in cmds],
                         [f"{d}/speedtest1_mvcc" for d in ("new", "old", "old", "new", "new", "old")])
        self.assertEqual(["--verify" in c for c in cmds], [True, True] + [False] * 4)
        self.assertIn("Candidate vs Baseline", output.getvalue())

    volcano = ("id,name,engine,rows,median_us,min_us,checksum\n" +
               "".join(f"V{i:02},Scan,2,15,2.0,1.0,0123456789abcdef\n" for i in range(1, 21)))

    def test_invalid_volcano(self):
        lines = self.volcano.splitlines()
        for out in ("", "\n".join(lines[:-1]), self.volcano + lines[1],
                    self.volcano.replace("2.0", "nan", 1), self.volcano.replace("2.0", "inf", 1),
                    self.volcano.replace("0123456789abcdef", "bad", 1)):
            with self.subTest(out=out), self.assertRaises(RuntimeError):
                compare.parse_volcano(out, "test")

    def test_volcano_checks_every_trial(self):
        for change in (("Scan", "Sort"), ("15,", "16,"), ("abcdef", "abcde0")):
            last = self.volcano.replace(*change, 1)
            with patch.object(compare, "run", side_effect=[self.volcano] * 3 + [last]), \
                    self.assertRaisesRegex(RuntimeError, "mismatch.*V01"):
                compare.suite_volcano("new", 2, 100, "old")
        output = io.StringIO()
        faster = self.volcano.replace("2.0", "1.0")
        with patch.object(compare, "run", side_effect=[self.volcano, faster, faster, self.volcano]), \
                contextlib.redirect_stdout(output):
            compare.suite_volcano("new", 2, 100, "old")
        self.assertIn("**40.0** | **20.0** | **-50.00% time**", output.getvalue())

    def test_time_deltas(self):
        self.assertEqual(compare.fmt_ms(0.9275), "927.5")
        self.assertEqual(compare.speedup(1000, 1001, show_delta=True), "+0.10% time")
        self.assertEqual(compare.speedup(1000, 999, show_delta=True), "-0.10% time")
        self.assertEqual(compare.speedup(2, 1), "2.00x faster")
        self.assertEqual(compare.speedup(1, 0, show_delta=True), "below timer resolution")

    def test_concurrency_status_and_both_mixed_metrics(self):
        rows = []
        for tid, fields in compare.CONC_METRICS.items():
            metrics = " ".join(f"{key}=1.0" for _, key in fields)
            rows.append(f"{tid} | example | 12.3 | {metrics} err=0 | OK")
        out = "\n".join(rows)
        self.assertEqual(len(compare.parse_concurrency(out, "test")), 10)
        for bad in ("\n".join(rows[:-1]), out.replace("OK", "ERR", 1),
                    out.replace("err=0", "err=1", 1), out.replace("w_com_s=1.0", "")):
            with self.assertRaises(RuntimeError):
                compare.parse_concurrency(bad, "test")


if __name__ == "__main__":
    unittest.main()
