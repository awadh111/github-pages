"""نماذج البيانات: الثغرات (Findings) ونتيجة الفحص."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

SEVERITIES = ["critical", "high", "medium", "low", "info"]

SEVERITY_AR = {
    "critical": "حرجة",
    "high": "عالية",
    "medium": "متوسطة",
    "low": "منخفضة",
    "info": "معلوماتية",
}

# نقاط الخصم من الدرجة الأمنية لكل مستوى خطورة
SEVERITY_PENALTY = {"critical": 30, "high": 15, "medium": 7, "low": 3, "info": 0}

# مهلة الإصلاح المقترحة لكل مستوى
SEVERITY_SLA = {
    "critical": "فوراً (خلال 24 ساعة)",
    "high": "خلال 7 أيام",
    "medium": "خلال 30 يوماً",
    "low": "خلال 90 يوماً",
    "info": "عند المراجعة القادمة",
}


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES)


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: List[str]
    snippets: Dict[str, str] = field(default_factory=dict)
    references: List[str] = field(default_factory=list)
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    effort: str = "منخفض"
    affected: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    confidence: str = "مؤكد"

    MAX_ITEMS = 15

    def add(self, url: Optional[str] = None, evidence: Optional[str] = None) -> None:
        if url and url not in self.affected and len(self.affected) < self.MAX_ITEMS:
            self.affected.append(url)
        if evidence and evidence not in self.evidence and len(self.evidence) < self.MAX_ITEMS:
            self.evidence.append(evidence)

    @property
    def severity_ar(self) -> str:
        return SEVERITY_AR.get(self.severity, self.severity)

    @property
    def sla(self) -> str:
        return SEVERITY_SLA.get(self.severity, "")

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity_ar"] = self.severity_ar
        d["sla"] = self.sla
        return d


@dataclass
class ScanResult:
    target: str
    started_at: str
    finished_at: str = ""
    duration_s: float = 0.0
    pages_scanned: List[str] = field(default_factory=list)
    requests_made: int = 0
    findings: List[Finding] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    checks_run: List[str] = field(default_factory=list)
    active_mode: bool = False

    def sorted_findings(self) -> List[Finding]:
        return sorted(self.findings, key=lambda f: (severity_rank(f.severity), f.category, f.id))

    def counts(self) -> Dict[str, int]:
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    def score(self) -> int:
        penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in self.findings)
        return max(0, 100 - penalty)

    def grade(self) -> str:
        s = self.score()
        counts = self.counts()
        if counts["critical"]:
            return "F"
        if s >= 90:
            return "A"
        if s >= 80:
            return "B"
        if s >= 65:
            return "C"
        if s >= 50:
            return "D"
        return "F"

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": round(self.duration_s, 2),
            "score": self.score(),
            "grade": self.grade(),
            "counts": self.counts(),
            "active_mode": self.active_mode,
            "requests_made": self.requests_made,
            "pages_scanned": self.pages_scanned,
            "checks_run": self.checks_run,
            "notes": self.notes,
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
