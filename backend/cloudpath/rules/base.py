from __future__ import annotations

from dataclasses import dataclass, field

from ..parser import Principal


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str  # "critical" | "high" | "medium"
    attacker: str  # name of the non-admin principal that can escalate
    path: list[str]  # node names from the attacker to the admin role
    story: str  # plain-language explanation (Azerbaijani)
    recommendation: str  # what to change (Azerbaijani)
    evidence: dict = field(default_factory=dict)


def grant_sources(principal: Principal, action: str, resource: str | None = None) -> list[str]:
    """Which policies give `principal` an Allow for `action` (on `resource`)?"""
    return sorted(
        {
            s.source
            for s in principal.statements
            if s.effect == "Allow" and s.covers_action(action) and s.covers_resource(resource)
        }
    )
