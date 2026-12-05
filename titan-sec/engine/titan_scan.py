"""TITAN SEC — Python analysis core (Phase 1, read-only).

Scope of this module (what it really does):
  * Walks a path the user explicitly selected.
  * Computes SHA-256 for each file (size-limited, symlinks not followed).
  * Matches the published EICAR antivirus test string (a harmless, standard
    test file) and an optional local hash list supplied by the user.

What it does NOT do:
  * It does not delete, move, quarantine, or modify any file.
  * It does not claim detection of unknown threats. A file that is not matched
    is reported as "no match", never as "clean".
  * It does not touch processes, the registry, services, or the network.

Every result carries an explicit verdict:
  "confirmed"   – matched a known test signature or a user-provided hash.
  "unavailable" – the file could not be read (permissions, locked, too large).
  "no_match"    – no rule matched. This is NOT a guarantee the file is safe.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Optional

# Standard EICAR anti-malware test string (harmless text, widely used for testing).
EICAR_SIGNATURE = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB; larger files are reported, not read
DEFAULT_MAX_FILES = 200_000
CHUNK = 1024 * 1024


@dataclass
class FileResult:
    path: str
    size: int = 0
    sha256: Optional[str] = None
    verdict: str = "no_match"          # confirmed | unavailable | no_match
    rule: Optional[str] = None         # name of the rule that matched
    reason: Optional[str] = None       # human-readable reason


@dataclass
class ScanSummary:
    root: str
    files_seen: int = 0
    files_hashed: int = 0
    confirmed: int = 0
    unavailable: int = 0
    no_match: int = 0
    stopped_early: bool = False
    results: list[FileResult] = field(default_factory=list)


class HashRules:
    """User-supplied SHA-256 blocklist (one hash per line, '#' for comments)."""

    def __init__(self, hashes: Iterable[str] = (), name: str = "user-hash-list"):
        self.name = name
        self._hashes = {h.strip().lower() for h in hashes if h.strip() and not h.startswith("#")}

    @classmethod
    def from_file(cls, path: Path) -> "HashRules":
        lines = path.read_text(encoding="utf-8").splitlines()
        return cls(lines, name=f"hash-list:{path.name}")

    def match(self, sha256: str) -> bool:
        return sha256 in self._hashes

    def __len__(self) -> int:
        return len(self._hashes)


def sha256_file(path: Path, chunk: int = CHUNK) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def contains_eicar(path: Path, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> bool:
    """True if the file contains the EICAR test string (checked across chunk borders)."""
    needle = EICAR_SIGNATURE
    tail = b""
    read = 0
    with open(path, "rb") as f:
        while True:
            block = f.read(CHUNK)
            if not block:
                return False
            read += len(block)
            window = tail + block
            if needle in window:
                return True
            tail = window[-(len(needle) - 1):]
            if read >= max_bytes:
                return False


def iter_files(root: Path) -> Iterator[Path]:
    """Yield regular files under root without following symlinks."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for name in filenames:
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            yield p


def scan_path(
    root: Path,
    rules: Optional[HashRules] = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
    keep_clean_results: bool = False,
) -> ScanSummary:
    root = Path(root).resolve()
    rules = rules or HashRules()
    summary = ScanSummary(root=str(root))

    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")

    targets = [root] if root.is_file() else iter_files(root)
    for path in targets:
        if summary.files_seen >= max_files:
            summary.stopped_early = True
            break
        summary.files_seen += 1
        res = FileResult(path=str(path))
        try:
            size = path.stat().st_size
            res.size = size
            if size > max_file_bytes:
                res.verdict = "unavailable"
                res.reason = f"file larger than limit ({size} > {max_file_bytes} bytes); not read"
                summary.unavailable += 1
                summary.results.append(res)
                continue

            res.sha256 = sha256_file(path)
            summary.files_hashed += 1

            if rules.match(res.sha256):
                res.verdict, res.rule = "confirmed", rules.name
                res.reason = "SHA-256 matches a user-provided blocklist entry"
            elif contains_eicar(path, max_file_bytes):
                res.verdict, res.rule = "confirmed", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
                res.reason = "Standard EICAR anti-malware test string (test file, not malware)"
        except (PermissionError, OSError) as exc:
            res.verdict = "unavailable"
            res.reason = f"could not read file: {exc.__class__.__name__}"

        if res.verdict == "confirmed":
            summary.confirmed += 1
            summary.results.append(res)
        elif res.verdict == "unavailable":
            summary.unavailable += 1
            summary.results.append(res)
        else:
            summary.no_match += 1
            if keep_clean_results:
                summary.results.append(res)
    return summary


def _main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="TITAN SEC read-only file analysis (Phase 1)")
    ap.add_argument("path", help="file or folder the user selected")
    ap.add_argument("--hash-list", type=Path, help="optional file with SHA-256 hashes, one per line")
    ap.add_argument("--max-file-mb", type=int, default=64)
    ap.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = ap.parse_args(argv)

    rules = HashRules.from_file(args.hash_list) if args.hash_list else HashRules()
    summary = scan_path(
        Path(args.path),
        rules=rules,
        max_file_bytes=args.max_file_mb * 1024 * 1024,
        max_files=args.max_files,
    )
    if args.json:
        print(json.dumps(asdict(summary), ensure_ascii=False, indent=2))
    else:
        print(f"Root: {summary.root}")
        print(f"Files seen: {summary.files_seen}  hashed: {summary.files_hashed}")
        print(f"Confirmed: {summary.confirmed}  unavailable: {summary.unavailable}  no match: {summary.no_match}")
        if summary.stopped_early:
            print("Stopped early: file limit reached")
        for r in summary.results:
            print(f"[{r.verdict}] {r.path} — {r.reason}")
    return 0


if __name__ == "__main__":
    sys.exit(_main())
