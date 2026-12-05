"""TITAN SEC — exact version-range matching for vulnerability records (Phase 1).

Matching rules (deliberately strict):
  * A product matches only by its normalized (vendor, product) identifier,
    never by display-name similarity.
  * A version matches only when it parses into numeric components and falls
    inside [introduced, fixed) (or [introduced, last_affected]).
  * If the installed version or the range cannot be parsed, the result is
    "unknown" — never "affected".
  * Confidence is reported explicitly so the UI can separate evidence levels.

The database of records is supplied by the caller (from an official feed in
production). This module contains no vulnerability data of its own.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Optional

_VERSION_RE = re.compile(r"^\d+(\.\d+)*$")


class VersionError(ValueError):
    pass


def parse_version(text: str) -> tuple[int, ...]:
    """Parse '1.2.3' into (1, 2, 3). Trailing zeros are ignored for comparison.

    Anything other than dot-separated digits raises VersionError: we do not
    guess at build suffixes such as '1.2.3-beta' or '1.2.3rc1'.
    """
    if not isinstance(text, str):
        raise VersionError("version must be a string")
    t = text.strip()
    if not _VERSION_RE.match(t):
        raise VersionError(f"unsupported version format: {text!r}")
    parts = [int(p) for p in t.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a2 = a + (0,) * (n - len(a))
    b2 = b + (0,) * (n - len(b))
    return (a2 > b2) - (a2 < b2)


def normalize_id(value: str) -> str:
    """Normalize a vendor/product identifier: lowercase, underscores and spaces to '-'."""
    v = value.strip().lower()
    v = re.sub(r"[\s_]+", "-", v)
    if not re.fullmatch(r"[a-z0-9][a-z0-9.+-]*", v):
        raise ValueError(f"invalid identifier: {value!r}")
    return v


@dataclass(frozen=True)
class VulnRecord:
    cve_id: str
    vendor: str
    product: str
    introduced: str            # inclusive lower bound, e.g. "0"
    fixed: Optional[str]       # exclusive upper bound (fixed version), or None
    last_affected: Optional[str] = None   # inclusive upper bound, used when fixed is None
    cvss: Optional[float] = None
    epss: Optional[float] = None
    known_exploited: bool = False
    source: str = ""

    def __post_init__(self):
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", self.cve_id):
            raise ValueError(f"invalid CVE id: {self.cve_id!r}")
        parse_version(self.introduced)
        if self.fixed is not None:
            parse_version(self.fixed)
        if self.last_affected is not None:
            parse_version(self.last_affected)
        if self.fixed is None and self.last_affected is None:
            raise ValueError(f"{self.cve_id}: needs 'fixed' or 'last_affected' to bound the range")
        if self.cvss is not None and not (0 <= self.cvss <= 10):
            raise ValueError(f"{self.cve_id}: CVSS out of range")
        if self.epss is not None and not (0 <= self.epss <= 1):
            raise ValueError(f"{self.cve_id}: EPSS out of range")


@dataclass(frozen=True)
class InstalledProduct:
    vendor: str
    product: str
    version: str


@dataclass(frozen=True)
class Finding:
    cve_id: str
    status: str                # "affected" | "not_affected" | "unknown"
    confidence: str            # "exact_product_and_version" | "product_unknown_version" | "none"
    fixed_in: Optional[str]
    cvss: Optional[float]
    epss: Optional[float]
    known_exploited: bool
    source: str
    reason: str


def assess(product: InstalledProduct, records: Iterable[VulnRecord]) -> list[Finding]:
    """Return one Finding per record for the same vendor/product identifier."""
    vendor = normalize_id(product.vendor)
    name = normalize_id(product.product)
    findings: list[Finding] = []
    try:
        installed = parse_version(product.version)
    except VersionError as exc:
        # Cannot judge a version we cannot parse; report only as unknown for matching records.
        for r in records:
            if normalize_id(r.vendor) == vendor and normalize_id(r.product) == name:
                findings.append(Finding(r.cve_id, "unknown", "product_unknown_version", r.fixed,
                                        r.cvss, r.epss, r.known_exploited, r.source,
                                        f"installed version not parseable: {exc}"))
        return findings

    for r in records:
        if normalize_id(r.vendor) != vendor or normalize_id(r.product) != name:
            continue
        intro = parse_version(r.introduced)
        affected = _cmp(installed, intro) >= 0
        if r.fixed is not None:
            affected = affected and _cmp(installed, parse_version(r.fixed)) < 0
            fixed_in = r.fixed
        else:
            affected = affected and _cmp(installed, parse_version(r.last_affected)) <= 0
            fixed_in = None
        findings.append(Finding(
            cve_id=r.cve_id,
            status="affected" if affected else "not_affected",
            confidence="exact_product_and_version",
            fixed_in=fixed_in,
            cvss=r.cvss, epss=r.epss, known_exploited=r.known_exploited, source=r.source,
            reason="installed version inside affected range" if affected
                   else "installed version outside affected range",
        ))
    return findings
