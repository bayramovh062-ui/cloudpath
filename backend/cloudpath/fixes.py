"""Generate guardrail policies from findings, apply them to an IAM export and
re-run the analysis to prove that the attack paths are gone.

The guardrail is an explicit Deny, which overrides any Allow. It is a fast, safe
containment step; the recommendation text in each finding describes the proper
long-term fix (remove or scope the permission).
"""
from __future__ import annotations

import copy

from .analyze import analyze
from .parser import build_account
from .rules.base import Finding
from .scoring import risk_score

POLICY_NAME = "cloudpath-guardrail"


def _statement(fix: dict) -> dict:
    return {"Effect": "Deny", "Action": list(fix["deny_actions"]), "Resource": list(fix["resources"])}


def fix_policy(finding: Finding) -> dict:
    """The IAM policy document to attach to `finding.attacker` to block the path."""
    return {"Version": "2012-10-17", "Statement": [_statement(finding.fix)]}


def apply_fixes(raw: dict, findings: list[Finding]) -> dict:
    """Return a copy of the IAM export with guardrail policies added (input is not modified)."""
    fixed = copy.deepcopy(raw)
    grouped: dict[tuple[str, str], list[dict]] = {}
    for f in findings:
        if f.fix:
            grouped.setdefault((f.fix["kind"], f.fix["name"]), []).append(f.fix)

    for (kind, name), fixes in grouped.items():
        if kind == "user":
            detail_key, name_key, list_key = "UserDetailList", "UserName", "UserPolicyList"
        else:
            detail_key, name_key, list_key = "RoleDetailList", "RoleName", "RolePolicyList"
        entry = next(e for e in fixed.get(detail_key, []) if e[name_key] == name)
        entry.setdefault(list_key, []).append(
            {
                "PolicyName": POLICY_NAME,
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [_statement(fx) for fx in fixes],
                },
            }
        )
    return fixed


def verify(raw: dict) -> dict:
    """Analyse, apply all guardrails, analyse again."""
    before = analyze(build_account(raw))
    fixed_raw = apply_fixes(raw, before)
    after = analyze(build_account(fixed_raw))
    return {
        "before": before,
        "after": after,
        "fixed_raw": fixed_raw,
        "score_before": risk_score(before),
        "score_after": risk_score(after),
    }
