"""Tests for the TITAN SEC Python analysis core. Standard library only."""
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import titan_scan as ts  # noqa: E402


class ScanTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, data: bytes) -> Path:
        p = self.dir / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def test_sha256_matches_hashlib(self):
        p = self.write("a.bin", b"hello titan")
        self.assertEqual(ts.sha256_file(p), hashlib.sha256(b"hello titan").hexdigest())

    def test_eicar_detected(self):
        p = self.write("eicar.com", ts.EICAR_SIGNATURE)
        summary = ts.scan_path(p)
        self.assertEqual(summary.confirmed, 1)
        self.assertEqual(summary.results[0].rule, "EICAR-STANDARD-ANTIVIRUS-TEST-FILE")

    def test_eicar_detected_across_chunk_boundary(self):
        # Place the signature so it straddles the internal read chunk boundary.
        pad = b"A" * (ts.CHUNK - 10)
        p = self.write("split.bin", pad + ts.EICAR_SIGNATURE + b"tail")
        self.assertTrue(ts.contains_eicar(p))

    def test_clean_file_is_no_match_not_clean(self):
        self.write("doc.txt", b"ordinary content")
        summary = ts.scan_path(self.dir)
        self.assertEqual(summary.confirmed, 0)
        self.assertEqual(summary.no_match, 1)  # reported as "no match", never "clean"

    def test_user_hash_list(self):
        data = b"custom-bad-sample"
        digest = hashlib.sha256(data).hexdigest()
        self.write("bad.bin", data)
        rules = ts.HashRules([digest, "# comment"], name="test-list")
        summary = ts.scan_path(self.dir, rules=rules)
        self.assertEqual(summary.confirmed, 1)
        self.assertEqual(summary.results[0].rule, "test-list")

    def test_oversize_file_is_unavailable_not_read(self):
        self.write("big.bin", b"x" * 2048)
        summary = ts.scan_path(self.dir, max_file_bytes=1024)
        self.assertEqual(summary.unavailable, 1)
        self.assertIsNone(summary.results[0].sha256)

    def test_max_files_stops_early(self):
        for i in range(5):
            self.write(f"f{i}.txt", b"x")
        summary = ts.scan_path(self.dir, max_files=2)
        self.assertTrue(summary.stopped_early)
        self.assertEqual(summary.files_seen, 2)

    def test_symlinks_are_not_followed(self):
        target = self.write("real.txt", ts.EICAR_SIGNATURE)
        link_dir = self.dir / "sub"
        link_dir.mkdir()
        try:
            os.symlink(target, link_dir / "link.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported on this platform")
        summary = ts.scan_path(self.dir)
        # Only the real file is seen; the symlink is skipped.
        self.assertEqual(summary.files_seen, 1)

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            ts.scan_path(self.dir / "does-not-exist")

    def test_nothing_is_modified_or_deleted(self):
        p = self.write("eicar.com", ts.EICAR_SIGNATURE)
        before = p.read_bytes()
        ts.scan_path(self.dir)
        self.assertTrue(p.exists())
        self.assertEqual(p.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
