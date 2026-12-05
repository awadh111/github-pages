# TITAN SEC — الدويا (Phase 1 status)

Intelligent Cybersecurity & System Protection Center. **This is an early, honest Phase 1 snapshot, not a finished antivirus product.**

## What is in this folder

| Path | Status |
|---|---|
| `index.html` | UI prototype matching the approved screenshot: RTL Arabic, English toggle, dark/light theme, sidebar, scan menu, five tool cards, footer. Runs in preview mode; it shows no fabricated numbers. Metrics that need the Windows engine show "غير متاح" / "Unavailable". |
| `engine/titan_scan.py` | Read-only Python analysis core: SHA-256 hashing, standard EICAR test-string detection, user hash-list matching, size and file-count limits, symlinks not followed. Never deletes, moves, or quarantines. |
| `tests/test_titan_scan.py` | 10 unit tests (standard library only). **All 10 pass** (`python3 -m unittest tests/test_titan_scan.py`). |

## What is NOT built yet (and why)

This work ran in a Linux container. The following need a Windows 11 machine with the .NET 10 SDK, Visual Studio, and a code-signing certificate, none of which are available here:

- WPF desktop app, MVVM, and the Windows Service with Named Pipes IPC (C#/.NET 10).
- C++ native engines (ETW, process and memory monitoring, file hashing engine).
- Microsoft Defender integration (must be tested on real Windows).
- Real-time protection, network center, firewall rules, privacy center, system health checks.
- SQLite schema (the 21 tables in the spec), quarantine with encryption, Update Center, installer (`TITAN-SEC-Setup-x64.exe`).
- Threat-intelligence feeds, vulnerability matching (CVE/NVD/KEV/EPSS), and the AI assistant.
- Security reports (PDF/Excel/CSV/JSON/HTML) and the SBOM.

The UI buttons for these areas show their real status. They do not pretend to work.

## Scanner limits (Phase 1)

- "no_match" means no rule matched. It does **not** mean the file is clean.
- Only the EICAR test string and user-provided SHA-256 hashes are matched. No heuristic, behavioral, or AI detection exists yet, so rootkits, bootkits, and fileless malware are **not** detected.
- Files over the size limit are reported as "unavailable", not read.

## Run

```bash
cd titan-sec
python3 -m unittest discover -s tests -v
python3 engine/titan_scan.py /path/to/folder --json
```

Open `index.html` in a browser (or via GitHub Pages at `/titan-sec/`).

## Next steps

1. Create the .NET 10 solution skeleton and move the UI into WPF on a Windows machine.
2. Port the scan contract to the C++ engine and agree the IPC message format.
3. Build the SQLite schema with migrations and tests.
4. Test Defender coexistence and EICAR detection on a Windows VM before any sensitive action.

Licenses of third-party libraries must be verified before adding them (the spec lists many that are not free to redistribute commercially).
