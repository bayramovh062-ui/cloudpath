from __future__ import annotations

from dataclasses import dataclass, field

from ..i18n import pick
from ..parser import Principal

_GUARDRAIL_CAVEAT_AZ = (
    " Diqqət: açıq Deny həmin hesabın qanuni işini (məsələn, CI/deploy prosesini) də "
    "dayandıra bilər; tətbiq etməzdən əvvəl hesabın real istifadəsini yoxlayın."
)
_GUARDRAIL_CAVEAT_EN = (
    " Note: an explicit Deny can also break legitimate work on that account "
    "(e.g. a CI/deploy pipeline); verify real usage before applying it."
)


def guardrail_caveat() -> str:
    return pick(_GUARDRAIL_CAVEAT_AZ, _GUARDRAIL_CAVEAT_EN)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str  # "critical" | "high" | "medium"
    attacker: str  # name of the non-admin principal that can escalate
    path: list[str]  # node names from the attacker to the admin outcome
    story: str  # plain-language explanation (Azerbaijani)
    recommendation: str  # what to change (Azerbaijani)
    evidence: dict = field(default_factory=dict)
    # Machine-readable guardrail: {"kind": "user"|"role", "name": str,
    # "deny_actions": [str], "resources": [str]}. Used by fixes.py.
    # Empty dict = manual remediation: no automatic Deny policy is generated.
    fix: dict = field(default_factory=dict)
    # True when the finding describes a path to administrator (or IAM control).
    # False for monitoring-evasion / exposure findings that cannot escalate;
    # assume_chain must not treat their principals as one-step escalators.
    reaches_admin: bool = True


def grant_sources(principal: Principal, action: str, resource: str | None = None) -> list[str]:
    """Which policies give `principal` an Allow for `action` (on `resource`)?"""
    return sorted(
        {
            s.source
            for s in principal.statements
            if s.effect == "Allow" and s.covers_action(action) and s.covers_resource(resource)
        }
    )


def pretty_source(source: str) -> str:
    """'managed:AdministratorAccess' -> 'AdministratorAccess (managed siyasət)'."""
    kind, _, name = source.partition(":")
    label = pick(
        {"managed": "managed siyasət", "inline": "inline siyasət"}.get(kind, kind),
        {"managed": "managed policy", "inline": "inline policy"}.get(kind, kind),
    )
    return f"{name} ({label})"
