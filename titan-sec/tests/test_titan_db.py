"""Tests for the TITAN SEC security database. Standard library only."""
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))

import titan_db as db  # noqa: E402

NOW = datetime.now(timezone.utc).isoformat()


class DbTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "titan.db"
        self.conn = db.connect(self.path)
        db.migrate(self.conn)

    def tearDown(self):
        self.conn.close()
        self._tmp.cleanup()

    def test_all_21_tables_created(self):
        self.assertTrue(db.EXPECTED_TABLES.issubset(db.table_names(self.conn)))
        self.assertEqual(len(db.EXPECTED_TABLES), 21)

    def test_version_recorded(self):
        self.assertEqual(db.current_version(self.conn), db.SCHEMA_VERSION)

    def test_migrate_is_idempotent(self):
        self.assertEqual(db.migrate(self.conn), db.SCHEMA_VERSION)

    def test_newer_database_is_refused(self):
        self.conn.execute(f"PRAGMA user_version = {db.SCHEMA_VERSION + 1}")
        with self.assertRaises(RuntimeError):
            db.migrate(self.conn)

    def test_failed_migration_rolls_back(self):
        bad = {2: ["CREATE TABLE Ok (id INTEGER)", "THIS IS NOT SQL"]}
        original = dict(db._MIGRATIONS)
        try:
            db._MIGRATIONS.update(bad)
            with self.assertRaises(sqlite3.Error):
                db.migrate(self.conn, target=2)
            self.assertNotIn("Ok", db.table_names(self.conn))
            self.assertEqual(db.current_version(self.conn), db.SCHEMA_VERSION)
        finally:
            db._MIGRATIONS.clear()
            db._MIGRATIONS.update(original)

    def test_check_constraints_reject_bad_values(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO SecurityAlerts(created_at,severity,evidence_level,title) "
                "VALUES (?,?,?,?)", (NOW, "ultra", "confirmed", "x"))
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO Vulnerabilities(cve_id,cvss_score,updated_at) VALUES ('CVE-1',11,?)", (NOW,))

    def test_hash_length_enforced_and_deduplicated(self):
        h = "a" * 64
        self.conn.execute("INSERT INTO FileHashes VALUES (?,?,?,?,?)", (h, 1, NOW, NOW, "no_match"))
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("INSERT INTO FileHashes VALUES (?,?,?,?,?)", (h, 1, NOW, NOW, "no_match"))
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("INSERT INTO FileHashes VALUES (?,?,?,?,?)", ("short", 1, NOW, NOW, "no_match"))

    def test_unique_cve_prevents_duplicates(self):
        self.conn.execute("INSERT INTO Vulnerabilities(cve_id,updated_at) VALUES ('CVE-2024-0001',?)", (NOW,))
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("INSERT INTO Vulnerabilities(cve_id,updated_at) VALUES ('CVE-2024-0001',?)", (NOW,))

    def test_foreign_keys_enforced_and_cascade(self):
        cur = self.conn.execute(
            "INSERT INTO ScanSessions(scan_type,started_at,status) VALUES ('quick',?,'completed')", (NOW,))
        sid = cur.lastrowid
        self.conn.execute(
            "INSERT INTO ScanResults(session_id,path,verdict,created_at) VALUES (?,?,?,?)",
            (sid, "C:/x.txt", "no_match", NOW))
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO ScanResults(session_id,path,verdict,created_at) VALUES (999,?,?,?)",
                ("C:/y.txt", "no_match", NOW))
        self.conn.execute("DELETE FROM ScanSessions WHERE id=?", (sid,))
        n = self.conn.execute("SELECT COUNT(*) FROM ScanResults").fetchone()[0]
        self.assertEqual(n, 0)

    def test_indexes_exist(self):
        names = {r[0] for r in self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        self.assertIn("ix_scanresults_sha", names)
        self.assertIn("ix_alerts_status", names)

    def test_integrity_check_passes(self):
        self.assertTrue(db.integrity_ok(self.conn))

    def test_backup_is_consistent_copy(self):
        self.conn.execute("INSERT INTO SecurityPolicies VALUES ('auto_scan','on',?)", (NOW,))
        self.conn.commit()
        dest = db.backup(self.conn, Path(self._tmp.name) / "backup" / "titan.bak")
        copy = sqlite3.connect(str(dest))
        try:
            v = copy.execute("SELECT value FROM SecurityPolicies WHERE key='auto_scan'").fetchone()[0]
            self.assertEqual(v, "on")
            self.assertEqual(copy.execute("PRAGMA user_version").fetchone()[0], db.SCHEMA_VERSION)
        finally:
            copy.close()

    def test_sensitive_columns_documented(self):
        for table, cols in db.SENSITIVE_COLUMNS.items():
            existing = {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")}
            for c in cols:
                self.assertIn(c, existing)


if __name__ == "__main__":
    unittest.main()
