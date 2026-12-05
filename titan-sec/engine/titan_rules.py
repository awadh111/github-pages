"""TITAN SEC — detection rule engine (Phase 1, read-only).

Rule types (no regular expressions, to avoid ReDoS):
  * sha256:   exact file hash match.
  * contains: all listed byte patterns appear in the file (bounded read).
  * extension: file name suffix match (case-insensitive). Only used together
              with another condition; an extension alone never confirms a threat.

A rule must have at least one condition. A rule confirms a threat only when
ALL of its conditions match. Rules are loaded from JSON and validated strictly;
an invalid rule file is rejected as a whole (no partial loading).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

ALLOWED_SEVERITY = {"critical", "medium", "low", "info"}
ALLOWED_CONDITIONS = {"sha256", "contains", "extension"}
MAX_CONTAINS_BYTES = 64 * 1024 * 1024
MAX_PATTERN_BYTES = 4096


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    name: str
    severity: str
    description: str
    sha256: Optional[str] = None
    contains: tuple[bytes, ...] = ()
    extension: Optional[str] = None
    source: str = "local"

    def conditions_count(self) -> int:
        return int(self.sha256 is not None) + int(bool(self.contains)) + int(self.extension is not None)


@dataclass
class RuleMatch:
    rule: str
    severity: str
    path: str
    reason: str


def _require_str(obj: dict, key: str, rule_name: str) -> str:
    v = obj.get(key)
    if not isinstance(v, str) or not v.strip():
        raise RuleError(f"rule '{rule_name}': '{key}' must be a non-empty string")
    return v


def parse_rule(obj: dict) -> Rule:
    if not isinstance(obj, dict):
        raise RuleError("each rule must be an object")
    unknown = set(obj) - {"name", "severity", "description", "sha256", "contains", "extension", "source"}
    name = _require_str(obj, "name", "?")
    if unknown:
        raise RuleError(f"rule '{name}': unknown keys {sorted(unknown)}")
    severity = _require_str(obj, "severity", name)
    if severity not in ALLOWED_SEVERITY:
        raise RuleError(f"rule '{name}': invalid severity '{severity}'")
    description = _require_str(obj, "description", name)

    sha = obj.get("sha256")
    if sha is not None:
        if not isinstance(sha, str) or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha.lower()):
            raise RuleError(f"rule '{name}': 'sha256' must be 64 hex characters")
        sha = sha.lower()

    contains_raw = obj.get("contains", [])
    if not isinstance(contains_raw, list):
        raise RuleError(f"rule '{name}': 'contains' must be a list of hex strings")
    contains: list[bytes] = []
    for item in contains_raw:
        if not isinstance(item, str):
            raise RuleError(f"rule '{name}': 'contains' items must be hex strings")
        try:
            b = bytes.fromhex(item)
        except ValueError as exc:
            raise RuleError(f"rule '{name}': invalid hex in 'contains'") from exc
        if not b or len(b) > MAX_PATTERN_BYTES:
            raise RuleError(f"rule '{name}': each pattern must be 1..{MAX_PATTERN_BYTES} bytes")
        contains.append(b)

    ext = obj.get("extension")
    if ext is not None:
        if not isinstance(ext, str) or not ext.startswith(".") or len(ext) < 2:
            raise RuleError(f"rule '{name}': 'extension' must look like '.exe'")
        ext = ext.lower()

    source = obj.get("source", "local")
    if not isinstance(source, str):
        raise RuleError(f"rule '{name}': 'source' must be a string")

    rule = Rule(name=name, severity=severity, description=description,
                sha256=sha, contains=tuple(contains), extension=ext, source=source)
    if rule.conditions_count() == 0:
        raise RuleError(f"rule '{name}': needs at least one condition")
    if ext is not None and rule.conditions_count() == 1:
        raise RuleError(f"rule '{name}': 'extension' alone cannot confirm a threat")
    return rule


def load_rules(path: Path) -> list[Rule]:
    """Load and validate a rule file. Any invalid rule rejects the whole file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("format") != "titan-rules/1":
        raise RuleError("rule file must be an object with format 'titan-rules/1'")
    items = data.get("rules")
    if not isinstance(items, list):
        raise RuleError("'rules' must be a list")
    rules = [parse_rule(i) for i in items]
    names = [r.name for r in rules]
    if len(names) != len(set(names)):
        raise RuleError("duplicate rule names")
    return rules


def _contains_all(path: Path, patterns: tuple[bytes, ...]) -> bool:
    longest = max(len(p) for p in patterns)
    remaining = set(patterns)
    tail = b""
    read = 0
    with open(path, "rb") as f:
        while True:
            block = f.read(1024 * 1024)
            if not block:
                break
            read += len(block)
            window = tail + block
            remaining = {p for p in remaining if p not in window}
            if not remaining:
                return True
            tail = window[-(longest - 1):] if longest > 1 else b""
            if read > MAX_CONTAINS_BYTES:
                return False
    return not remaining


def evaluate(path: Path, rules: list[Rule], sha256: Optional[str] = None) -> list[RuleMatch]:
    """Return the rules whose conditions ALL match this file."""
    path = Path(path)
    if sha256 is None:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1024 * 1024), b""):
                h.update(block)
        sha256 = h.hexdigest()
    matches: list[RuleMatch] = []
    name_lower = path.name.lower()
    for r in rules:
        if r.sha256 is not None and r.sha256 != sha256:
            continue
        if r.extension is not None and not name_lower.endswith(r.extension):
            continue
        if r.contains and not _contains_all(path, r.contains):
            continue
        matches.append(RuleMatch(rule=r.name, severity=r.severity, path=str(path),
                                 reason=r.description))
    return matches
