"""Tests for the TITAN SEC rule engine. Standard library only."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import titan_rules as tr  # noqa: E402
import titan_scan as ts  # noqa: E402


def _rule(**kw):
    base = {"name": "R1", "severity": "medium", "description": "test rule"}
    base.update(kw)
    return base


class RuleParsingTests(unittest.TestCase):
    def test_shipped_rule_file_loads(self):
        rules = tr.load_rules(ROOT / "rules" / "titan_rules.json")
        self.assertEqual([r.name for r in rules], ["EICAR-STANDARD-ANTIVIRUS-TEST-FILE"])

    def test_rejects_unknown_key(self):
        with self.assertRaises(tr.RuleError):
            tr.parse_rule(_rule(sha256="a" * 64, regex="x"))

    def test_rejects_bad_severity(self):
        with self.assertRaises(tr.RuleError):
            tr.parse_rule(_rule(severity="huge", sha256="a" * 64))

    def test_rejects_rule_without_condition(self):
        with self.assertRaises(tr.RuleError):
            tr.parse_rule(_rule())

    def test_extension_alone_cannot_confirm(self):
        with self.assertRaises(tr.RuleError):
            tr.parse_rule(_rule(extension=".exe"))

    def test_rejects_bad_hash_and_hex(self):
        with self.assertRaises(tr.RuleError):
            tr.parse_rule(_rule(sha256="xyz"))
        with self.assertRaises(tr.RuleError):
            tr.parse_rule(_rule(contains=["zz"]))
        with self.assertRaises(tr.RuleError):
            tr.parse_rule(_rule(contains=[""]))

    def test_invalid_file_rejects_everything(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.json"
            p.write_text(json.dumps({
                "format": "titan-rules/1",
                "rules": [_rule(sha256="a" * 64), _rule(name="R2", severity="nope", sha256="b" * 64)],
            }), encoding="utf-8")
            with self.assertRaises(tr.RuleError):
                tr.load_rules(p)

    def test_wrong_format_and_duplicates_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.json"
            p.write_text(json.dumps({"format": "other", "rules": []}), encoding="utf-8")
            with self.assertRaises(tr.RuleError):
                tr.load_rules(p)
            p.write_text(json.dumps({"format": "titan-rules/1", "rules": [
                _rule(sha256="a" * 64), _rule(sha256="b" * 64)]}), encoding="utf-8")
            with self.assertRaises(tr.RuleError):
                tr.load_rules(p)


class RuleEvaluationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def f(self, name, data):
        p = self.dir / name
        p.write_bytes(data)
        return p

    def test_eicar_rule_matches_test_file(self):
        rules = tr.load_rules(ROOT / "rules" / "titan_rules.json")
        p = self.f("eicar.com", ts.EICAR_SIGNATURE)
        m = tr.evaluate(p, rules)
        self.assertEqual([x.rule for x in m], ["EICAR-STANDARD-ANTIVIRUS-TEST-FILE"])

    def test_clean_file_no_match(self):
        rules = tr.load_rules(ROOT / "rules" / "titan_rules.json")
        self.assertEqual(tr.evaluate(self.f("a.txt", b"hello"), rules), [])

    def test_all_conditions_must_match(self):
        r = tr.parse_rule(_rule(contains=["6162", "6364"], extension=".bin"))
        self.assertEqual(len(tr.evaluate(self.f("x.bin", b"ab--cd"), [r])), 1)  # both patterns + extension
        self.assertEqual(tr.evaluate(self.f("y.txt", b"ab--cd"), [r]), [])  # wrong extension
        self.assertEqual(tr.evaluate(self.f("z.bin", b"ab only"), [r]), [])  # missing second pattern

    def test_pattern_across_chunk_boundary(self):
        pattern = b"SPLITPATTERN"
        data = b"A" * (1024 * 1024 - 5) + pattern + b"B" * 10
        r = tr.parse_rule(_rule(contains=[pattern.hex()]))
        self.assertEqual(len(tr.evaluate(self.f("big.bin", data), [r])), 1)

    def test_hash_rule(self):
        import hashlib
        data = b"custom sample"
        r = tr.parse_rule(_rule(sha256=hashlib.sha256(data).hexdigest()))
        self.assertEqual(len(tr.evaluate(self.f("s.bin", data), [r])), 1)
        self.assertEqual(tr.evaluate(self.f("t.bin", b"other"), [r]), [])


if __name__ == "__main__":
    unittest.main()
