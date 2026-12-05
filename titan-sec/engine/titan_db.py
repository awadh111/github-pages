"""TITAN SEC — security database (SQLite), Phase 1.

* Creates the 21 tables from the specification.
* Versioned migrations (PRAGMA user_version) with transactional apply.
* Indexes for common lookups and UNIQUE constraints to prevent duplicates.
* Integrity check and online backup via the SQLite backup API.

Not implemented here (documented, not claimed):
* Encryption of sensitive columns. This needs Windows DPAPI or a vetted
  library on the target platform; the columns are only marked as sensitive.
* Retention enforcement jobs (the policy table exists; the job does not).
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Optional

SCHEMA_VERSION = 1

# (table, sensitive_columns) — sensitive columns must be encrypted once the
# platform crypto layer exists. Listed here so the policy is explicit in code.
SENSITIVE_COLUMNS = {
    "Quarantine": ["original_path"],
    "AuditLogs": ["details"],
    "UserSettings": ["api_key_ref"],
}

_MIGRATIONS: dict[int, list[str]] = {
    1: [
        """CREATE TABLE Threats (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL CHECK (category IN (
              'virus','worm','trojan','ransomware','spyware','adware','rootkit','bootkit',
              'fileless','keylogger','backdoor','cryptojacking','malicious_script','pup',
              'malicious_dll','malicious_extension','suspicious_behavior','test_file','other')),
            severity TEXT NOT NULL CHECK (severity IN ('critical','medium','low','info')),
            description TEXT,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            UNIQUE (name, category)
        )""",
        """CREATE TABLE MalwareSignatures (
            id INTEGER PRIMARY KEY,
            threat_id INTEGER REFERENCES Threats(id) ON DELETE CASCADE,
            engine TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            rule_version TEXT,
            source TEXT,
            added_at TEXT NOT NULL,
            UNIQUE (engine, rule_name, rule_version)
        )""",
        """CREATE TABLE FileHashes (
            sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64),
            size INTEGER NOT NULL CHECK (size >= 0),
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            verdict TEXT NOT NULL CHECK (verdict IN ('confirmed','no_match','unavailable'))
        )""",
        """CREATE TABLE ScanSessions (
            id INTEGER PRIMARY KEY,
            scan_type TEXT NOT NULL CHECK (scan_type IN ('full','quick','custom','realtime')),
            started_at TEXT NOT NULL,
            finished_at TEXT,
            status TEXT NOT NULL CHECK (status IN ('running','completed','cancelled','failed','paused')),
            files_seen INTEGER NOT NULL DEFAULT 0,
            files_hashed INTEGER NOT NULL DEFAULT 0
        )""",
        """CREATE TABLE ScanResults (
            id INTEGER PRIMARY KEY,
            session_id INTEGER NOT NULL REFERENCES ScanSessions(id) ON DELETE CASCADE,
            path TEXT NOT NULL,
            sha256 TEXT REFERENCES FileHashes(sha256),
            threat_id INTEGER REFERENCES Threats(id),
            verdict TEXT NOT NULL CHECK (verdict IN ('confirmed','no_match','unavailable')),
            engine TEXT,
            reason TEXT,
            created_at TEXT NOT NULL,
            UNIQUE (session_id, path)
        )""",
        """CREATE TABLE Vulnerabilities (
            id INTEGER PRIMARY KEY,
            cve_id TEXT NOT NULL UNIQUE,
            description TEXT,
            cvss_score REAL CHECK (cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)),
            epss_score REAL CHECK (epss_score IS NULL OR (epss_score >= 0 AND epss_score <= 1)),
            known_exploited INTEGER NOT NULL DEFAULT 0 CHECK (known_exploited IN (0,1)),
            source TEXT,
            updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE InstalledSoftware (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            publisher TEXT,
            version TEXT NOT NULL,
            install_path TEXT,
            detected_at TEXT NOT NULL,
            UNIQUE (name, version, install_path)
        )""",
        """CREATE TABLE NetworkConnections (
            id INTEGER PRIMARY KEY,
            observed_at TEXT NOT NULL,
            protocol TEXT NOT NULL CHECK (protocol IN ('tcp','udp')),
            local_address TEXT NOT NULL,
            local_port INTEGER NOT NULL CHECK (local_port BETWEEN 0 AND 65535),
            remote_address TEXT,
            remote_port INTEGER CHECK (remote_port IS NULL OR remote_port BETWEEN 0 AND 65535),
            state TEXT,
            pid INTEGER,
            process_name TEXT
        )""",
        """CREATE TABLE SystemEvents (
            id INTEGER PRIMARY KEY,
            observed_at TEXT NOT NULL,
            source TEXT NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL CHECK (severity IN ('critical','medium','low','info')),
            message TEXT NOT NULL
        )""",
        """CREATE TABLE SecurityAlerts (
            id INTEGER PRIMARY KEY,
            created_at TEXT NOT NULL,
            severity TEXT NOT NULL CHECK (severity IN ('critical','medium','low','info')),
            evidence_level TEXT NOT NULL CHECK (evidence_level IN ('confirmed','suspected','unavailable')),
            title TEXT NOT NULL,
            details TEXT,
            status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','closed'))
        )""",
        """CREATE TABLE Quarantine (
            id INTEGER PRIMARY KEY,
            file_name TEXT NOT NULL,
            original_path TEXT NOT NULL,
            sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
            threat_id INTEGER REFERENCES Threats(id),
            detected_at TEXT NOT NULL,
            engine TEXT NOT NULL,
            reason TEXT NOT NULL,
            confidence TEXT NOT NULL CHECK (confidence IN ('confirmed','suspected')),
            status TEXT NOT NULL DEFAULT 'quarantined' CHECK (status IN (
              'quarantined','restored','deleted','rescan_clean','rescan_threat'))
        )""",
        """CREATE TABLE RepairActions (
            id INTEGER PRIMARY KEY,
            created_at TEXT NOT NULL,
            problem TEXT NOT NULL,
            evidence TEXT NOT NULL,
            severity TEXT NOT NULL CHECK (severity IN ('critical','medium','low','info')),
            level INTEGER NOT NULL CHECK (level IN (1,2,3)),
            action TEXT NOT NULL,
            reversible INTEGER NOT NULL CHECK (reversible IN (0,1)),
            backup_ref TEXT,
            approved_at TEXT,
            executed_at TEXT,
            verification TEXT
        )""",
        """CREATE TABLE RestoreRecords (
            id INTEGER PRIMARY KEY,
            quarantine_id INTEGER NOT NULL REFERENCES Quarantine(id),
            restored_at TEXT NOT NULL,
            restored_to TEXT NOT NULL,
            approved_by_user INTEGER NOT NULL CHECK (approved_by_user IN (0,1))
        )""",
        """CREATE TABLE ThreatIntelligence (
            id INTEGER PRIMARY KEY,
            indicator TEXT NOT NULL,
            indicator_type TEXT NOT NULL CHECK (indicator_type IN ('ip','domain','url','sha256')),
            source TEXT NOT NULL,
            reputation TEXT CHECK (reputation IN ('bad','suspicious','good','unknown')),
            fetched_at TEXT NOT NULL,
            expires_at TEXT,
            UNIQUE (indicator, indicator_type, source)
        )""",
        """CREATE TABLE UpdateHistory (
            id INTEGER PRIMARY KEY,
            component TEXT NOT NULL,
            version_from TEXT,
            version_to TEXT NOT NULL,
            applied_at TEXT NOT NULL,
            signature_verified INTEGER NOT NULL CHECK (signature_verified IN (0,1)),
            result TEXT NOT NULL CHECK (result IN ('success','failed','rolled_back'))
        )""",
        """CREATE TABLE SecurityPolicies (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE UserSettings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            api_key_ref TEXT,
            updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE AuditLogs (
            id INTEGER PRIMARY KEY,
            occurred_at TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT,
            outcome TEXT NOT NULL CHECK (outcome IN ('success','denied','failed')),
            details TEXT
        )""",
        """CREATE TABLE DeviceHealth (
            id INTEGER PRIMARY KEY,
            observed_at TEXT NOT NULL,
            cpu_percent REAL CHECK (cpu_percent IS NULL OR (cpu_percent >= 0 AND cpu_percent <= 100)),
            memory_percent REAL CHECK (memory_percent IS NULL OR (memory_percent >= 0 AND memory_percent <= 100)),
            disk_free_bytes INTEGER CHECK (disk_free_bytes IS NULL OR disk_free_bytes >= 0)
        )""",
        """CREATE TABLE EngineStatus (
            engine TEXT PRIMARY KEY,
            state TEXT NOT NULL CHECK (state IN ('running','stopped','unavailable','error')),
            version TEXT,
            last_heartbeat TEXT
        )""",
        """CREATE TABLE FeedStatus (
            feed TEXT PRIMARY KEY,
            last_success TEXT,
            last_error TEXT,
            entries INTEGER NOT NULL DEFAULT 0 CHECK (entries >= 0)
        )""",
        # Indexes for common lookups
        "CREATE INDEX ix_scanresults_session ON ScanResults(session_id)",
        "CREATE INDEX ix_scanresults_sha ON ScanResults(sha256)",
        "CREATE INDEX ix_scansessions_started ON ScanSessions(started_at)",
        "CREATE INDEX ix_alerts_created ON SecurityAlerts(created_at)",
        "CREATE INDEX ix_alerts_status ON SecurityAlerts(status)",
        "CREATE INDEX ix_events_observed ON SystemEvents(observed_at)",
        "CREATE INDEX ix_netconn_observed ON NetworkConnections(observed_at)",
        "CREATE INDEX ix_audit_occurred ON AuditLogs(occurred_at)",
        "CREATE INDEX ix_quarantine_status ON Quarantine(status)",
        "CREATE INDEX ix_ti_indicator ON ThreatIntelligence(indicator)",
        "CREATE INDEX ix_health_observed ON DeviceHealth(observed_at)",
    ],
}

EXPECTED_TABLES = {
    "Threats", "MalwareSignatures", "FileHashes", "ScanSessions", "ScanResults",
    "Vulnerabilities", "InstalledSoftware", "NetworkConnections", "SystemEvents",
    "SecurityAlerts", "Quarantine", "RepairActions", "RestoreRecords",
    "ThreatIntelligence", "UpdateHistory", "SecurityPolicies", "UserSettings",
    "AuditLogs", "DeviceHealth", "EngineStatus", "FeedStatus",
}


def connect(path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def current_version(conn: sqlite3.Connection) -> int:
    return conn.execute("PRAGMA user_version").fetchone()[0]


def migrate(conn: sqlite3.Connection, target: int = SCHEMA_VERSION) -> int:
    """Apply pending migrations. Each migration is atomic; on error nothing from it is kept."""
    version = current_version(conn)
    if version > target:
        raise RuntimeError(f"database version {version} is newer than supported {target}")
    for v in range(version + 1, target + 1):
        statements = _MIGRATIONS.get(v)
        if statements is None:
            raise RuntimeError(f"missing migration {v}")
        conn.execute("BEGIN IMMEDIATE")
        try:
            for stmt in statements:
                conn.execute(stmt)
            conn.execute(f"PRAGMA user_version = {int(v)}")
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    return current_version(conn)


def integrity_ok(conn: sqlite3.Connection) -> bool:
    row = conn.execute("PRAGMA integrity_check").fetchone()
    return row[0] == "ok"


def table_names(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    return {r[0] for r in rows}


def backup(conn: sqlite3.Connection, dest: str | Path) -> Path:
    """Consistent online backup using the SQLite backup API."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    target = sqlite3.connect(str(dest))
    try:
        conn.backup(target)
    finally:
        target.close()
    return dest
