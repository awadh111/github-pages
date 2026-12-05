"""Tests for exact version-range matching. Standard library only.

All CVE records below are SYNTHETIC test fixtures (CVE-2099-*), used only to
verify matching logic. They are not real vulnerabilities and must never be
shipped as operational data.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))

import titan_vuln as tv  # noqa: E402


def rec(**kw):
    base = dict(cve_id="CVE-2099-0001", vendor="ExampleSoft", product="Example Viewer",
                introduced="0", fixed="2.5.0", source="synthetic-test-fixture")
    base.update(kw)
    return tv.VulnRecord(**base)


class VersionTests(unittest.TestCase):
    def test_parse_and_trailing_zero_normalization(self):
        self.assertEqual(tv.parse_version("1.2.0"), (1, 2))
        self.assertEqual(tv.parse_version("10.0.19045"), (10, 0, 19045))

    def test_numeric_not_lexical_comparison(self):
        self.assertEqual(tv._cmp(tv.parse_version("2.10"), tv.parse_version("2.9")), 1)

    def test_equal_with_padding(self):
        self.assertEqual(tv._cmp(tv.parse_version("1.2"), tv.parse_version("1.2.0.0")), 0)

    def test_unsupported_formats_rejected(self):
        for bad in ["1.2.3-beta", "1.2.3rc1", "v1.2", "", "1..2", "1,2"]:
            with self.assertRaises(tv.VersionError):
                tv.parse_version(bad)


class MatchTests(unittest.TestCase):
    def product(self, version, vendor="ExampleSoft", name="example-viewer"):
        return tv.InstalledProduct(vendor, name, version)

    def test_inside_range_is_affected(self):
        f = tv.assess(self.product("2.4.9"), [rec()])
        self.assertEqual(f[0].status, "affected")
        self.assertEqual(f[0].confidence, "exact_product_and_version")

    def test_fixed_version_is_not_affected(self):
        f = tv.assess(self.product("2.5.0"), [rec()])
        self.assertEqual(f[0].status, "not_affected")

    def test_before_introduced_is_not_affected(self):
        f = tv.assess(self.product("1.0"), [rec(introduced="1.2")])
        self.assertEqual(f[0].status, "not_affected")

    def test_last_affected_inclusive_when_no_fix(self):
        r = rec(fixed=None, last_affected="3.1")
        self.assertEqual(tv.assess(self.product("3.1"), [r])[0].status, "affected")
        self.assertEqual(tv.assess(self.product("3.2"), [r])[0].status, "not_affected")

    def test_unparseable_installed_version_is_unknown_never_affected(self):
        f = tv.assess(self.product("2.4.9-beta"), [rec()])
        self.assertEqual(f[0].status, "unknown")
        self.assertEqual(f[0].confidence, "product_unknown_version")

    def test_similar_name_does_not_match(self):
        # Same display-like name, different vendor: must not match.
        f = tv.assess(self.product("2.4.9", vendor="OtherVendor"), [rec()])
        self.assertEqual(f, [])
        # Similar product name with different identifier: must not match.
        f = tv.assess(self.product("2.4.9", name="example-viewer-pro"), [rec()])
        self.assertEqual(f, [])

    def test_identifier_normalization_matches_case_and_separators(self):
        f = tv.assess(tv.InstalledProduct("EXAMPLESOFT", "Example_Viewer", "2.4"), [rec()])
        self.assertEqual(len(f), 1)

    def test_metadata_carried_through(self):
        f = tv.assess(self.product("2.4"), [rec(cvss=7.5, epss=0.42, known_exploited=True)])[0]
        self.assertEqual((f.cvss, f.epss, f.known_exploited), (7.5, 0.42, True))
        self.assertEqual(f.source, "synthetic-test-fixture")


class RecordValidationTests(unittest.TestCase):
    def test_bad_cve_id(self):
        with self.assertRaises(ValueError):
            rec(cve_id="CVE-bad")

    def test_range_must_be_bounded(self):
        with self.assertRaises(ValueError):
            rec(fixed=None, last_affected=None)

    def test_scores_range_checked(self):
        with self.assertRaises(ValueError):
            rec(cvss=11)
        with self.assertRaises(ValueError):
            rec(epss=1.5)

    def test_invalid_identifier(self):
        with self.assertRaises(ValueError):
            tv.normalize_id("bad/vendor")


if __name__ == "__main__":
    unittest.main()
