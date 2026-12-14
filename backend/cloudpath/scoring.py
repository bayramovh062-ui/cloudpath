"""Simple risk score: sum of finding weights (lower is better, 0 = no known path)."""
from __future__ import annotations

from .rules.base import Finding

WEIGHTS = {"critical": 10, "high": 5, "medium": 2}


def risk_score(findings: list[Finding]) -> int:
    return sum(WEIGHTS.get(f.severity, 0) for f in findings)


def risk_score_note(rules_checked: int) -> str:
    """What a score means, shown next to it in the UI (Azerbaijani).

    The score only counts paths that CloudPath's own rules can see, so 0 must never
    be read as "the account is safe".
    """
    return (
        f"Risk balı 0 = bilinən {rules_checked} qaydaya görə yol tapılmadı. Bu, hesabın "
        f"təhlükəsiz olduğu demək deyil: alət permission boundary, SCP və resurs siyasətlərini "
        f"nəzərə almır və yalnız bu qaydalarla bilinən yolları görür."
    )
