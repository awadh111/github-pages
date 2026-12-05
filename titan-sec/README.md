# TITAN SEC — الدويا (Phase 1 status)

Intelligent Cybersecurity & System Protection Center. **This is an early, honest Phase 1 snapshot, not a finished antivirus product.**

## What is in this folder

| Path | Status |
|---|---|
| `index.html` | UI prototype matching the approved screenshot: RTL Arabic, English toggle, dark/light theme, sidebar, scan menu, five tool cards, footer. Runs in preview mode; it shows no fabricated numbers. Metrics that need the Windows engine show "غير متاح" / "Unavailable". |
| `engine/titan_scan.py` | Read-only Python analysis core: SHA-256 hashing, standard EICAR test-string detection, user hash-list matching, size and file-count limits, symlinks not followed. Never deletes, moves, or quarantines. |
| `engine/titan_db.py` | SQLite security database: all 21 tables from the spec, versioned migrations (atomic, rollback on failure), CHECK constraints, UNIQUE de-duplication, foreign keys with cascade, indexes, integrity check, and online backup. **Sensitive columns are marked but NOT encrypted yet** (needs Windows DPAPI or a vetted library). Retention jobs are not implemented. |
| `tests/test_titan_scan.py` | 10 unit tests for the scanner. |
| `tests/test_titan_db.py` | 13 tests for the database. |
| `engine/titan_rules.py` | Detection rule engine. JSON rules (`format: titan-rules/1`) with exact SHA-256, byte-pattern (AND) and extension conditions. No regex (ReDoS-safe). Any invalid rule rejects the whole file. An extension alone never confirms a threat. |
| `rules/titan_rules.json` | Shipped rules: the standard EICAR test file only. |
| `engine/titan_vuln.py` | Exact version-range matching. Products match only by normalized vendor+product identifier, never by name similarity. Versions must be pure dotted digits; anything else is `unknown`, never `affected`. **Contains no vulnerability data**; records come from the caller. |
| `tests/test_titan_rules.py`, `tests/test_titan_vuln.py` | Rule and matching tests. Vulnerability fixtures are synthetic (`CVE-2099-*`) and are for tests only. |

**Test status:** all 52 pass (`python3 -m unittest discover -s tests -v`), run on Linux with Python's standard library.

## What is NOT built yet (and why)

This work ran in a Linux container. The following need a Windows 11 machine with the .NET 10 SDK, Visual Studio, and a code-signing certificate, none of which are available here:

- WPF desktop app, MVVM, and the Windows Service with Named Pipes IPC (C#/.NET 10).
- C++ native engines (ETW, process and memory monitoring, file hashing engine).
- Microsoft Defender integration (must be tested on real Windows).
- Real-time protection, network center, firewall rules, privacy center, system health checks.
- Quarantine with encryption, Update Center, installer (`TITAN-SEC-Setup-x64.exe`), encryption of sensitive DB columns, retention jobs.
- Threat-intelligence feeds, vulnerability matching (CVE/NVD/KEV/EPSS), and the AI assistant.
- Security reports (PDF/Excel/CSV/JSON/HTML) and the SBOM.

The UI buttons for these areas show their real status. They do not pretend to work.

## Scanner limits (Phase 1)

- "no_match" means no rule matched. It does **not** mean the file is clean.
- Only the EICAR test string, user-provided SHA-256 hashes, and rules you write are matched. No heuristic, behavioral, or AI detection exists yet, so rootkits, bootkits, and fileless malware are **not** detected.
- The vulnerability matcher has no feed. Until an official source (NVD, OSV, etc.) is connected and its license is checked, it finds nothing on a real machine.
- Files over the size limit are reported as "unavailable", not read.

## Run

```bash
cd titan-sec
python3 -m unittest discover -s tests -v
python3 engine/titan_scan.py /path/to/folder --json
```

Local test layout note: the tests put `engine/` on `sys.path`, so run them from `titan-sec/` as above.

Open `index.html` in a browser (or via GitHub Pages at `/titan-sec/`).

## Next steps

1. Create the .NET 10 solution skeleton and move the UI into WPF on a Windows machine.
2. Port the scan contract to the C++ engine and agree the IPC message format.
3. Build the SQLite schema with migrations and tests.
4. Test Defender coexistence and EICAR detection on a Windows VM before any sensitive action.

Licenses of third-party libraries must be verified before adding them (the spec lists many that are not free to redistribute commercially).
