"""Bounded 0-25 risk score.

Raw points are the sum of finding weights (critical 10, high 5, medium 2).
For display, raw points up to 15 count fully; every point beyond 15 counts
at half value and the result is capped at 25 (reached at raw 35). The score
is always an integer in [0, 25] and is monotonic in the raw score — equal
displayed scores can occur because of rounding or saturation.
"""
from __future__ import annotations

import math

from .i18n import pick
from .rules.base import Finding

WEIGHTS = {"critical": 10, "high": 5, "medium": 2}

# Display scale parameters (see module docstring).
FULL_RAW = 15
MAX_SCORE = 25


def raw_score(findings: list[Finding]) -> int:
    """Unbounded weighted sum, kept for auditability."""
    return sum(WEIGHTS.get(f.severity, 0) for f in findings)


def scale_raw(raw: int) -> int:
    """Map raw points to the bounded display score: integer in [0, 25],
    monotonic non-decreasing (equal scores may occur via rounding/saturation)."""
    scaled = raw if raw <= FULL_RAW else FULL_RAW + (raw - FULL_RAW) / 2
    return max(0, min(MAX_SCORE, int(math.floor(scaled + 0.5))))  # round half up


def risk_score(findings: list[Finding]) -> int:
    return scale_raw(raw_score(findings))


def risk_score_note(rules_checked: int) -> str:
    """What a score means, shown next to it in the UI (Azerbaijani).

    The score only counts paths that CloudPath's own rules can see, so 0 must never
    be read as "the account is safe".
    """
    return pick(
        f"Risk balı 0 = bilinən {rules_checked} qaydaya görə yol tapılmadı. Bal "
        f"0–25 aralığındadır (kritik = 10, yüksək = 5, orta = 2; 15-dən yuxarı "
        f"xalların əlavəsi yarı qiymətlə sayılır). Bu, hesabın təhlükəsiz olduğu "
        f"demək deyil: alət permission boundary, SCP və resurs siyasətlərini "
        f"nəzərə almır və yalnız bu qaydalarla bilinən yolları görür.",
        f"Risk score 0 = no path found under the known {rules_checked} rules. The "
        f"score is on a 0–25 scale (critical = 10, high = 5, medium = 2; points "
        f"beyond 15 count at half value). This does not mean the account is safe: "
        f"the tool does not consider permission boundaries, SCPs and resource "
        f"policies, and only sees paths known to these rules.",
    )
