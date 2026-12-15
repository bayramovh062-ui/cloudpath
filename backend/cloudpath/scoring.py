"""Simple risk score: sum of finding weights (lower is better, 0 = no known path)."""
from __future__ import annotations

from .i18n import pick
from .rules.base import Finding

WEIGHTS = {"critical": 10, "high": 5, "medium": 2}


def risk_score(findings: list[Finding]) -> int:
    return sum(WEIGHTS.get(f.severity, 0) for f in findings)


def risk_score_note(rules_checked: int) -> str:
    """What a score means, shown next to it in the UI (Azerbaijani).

    The score only counts paths that CloudPath's own rules can see, so 0 must never
    be read as "the account is safe".
    """
    return pick(
        f"Risk balı 0 = bilinən {rules_checked} qaydaya görə yol tapılmadı. Bu, hesabın "
        f"təhlükəsiz olduğu demək deyil: alət permission boundary, SCP və resurs siyasətlərini "
        f"nəzərə almır və yalnız bu qaydalarla bilinən yolları görür.",
        f"Risk score 0 = no path found under the known {rules_checked} rules. This does "
        f"not mean the account is safe: the tool does not consider permission boundaries, "
        f"SCPs and resource policies, and only sees paths known to these rules.",
    )
