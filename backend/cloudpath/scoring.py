"""Simple risk score: sum of finding weights (lower is better, 0 = no known path)."""
from __future__ import annotations

from .rules.base import Finding

WEIGHTS = {"critical": 10, "high": 5, "medium": 2}


def risk_score(findings: list[Finding]) -> int:
    return sum(WEIGHTS.get(f.severity, 0) for f in findings)
