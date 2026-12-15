"""Statement/policy-level diff between two versions of an IAM policy list.

Used to show what the generated guardrail actually changed for a principal:
policies are compared by PolicyName; a policy present only afterwards is
"added", only before is "removed", and a document that differs is "changed".
Nothing is ever invented: identical inputs produce an empty diff.
"""
from __future__ import annotations

from .i18n import pick


def _key(policy: dict) -> str:
    return policy.get("PolicyName") or pick("(adsız)", "(unnamed)")


def diff_policies(before: list[dict], after: list[dict]) -> list[dict]:
    """Diff two lists of {"PolicyName": ..., "PolicyDocument": ...} entries.

    Returns entries {"change": "added"|"removed"|"changed", "policy_name": str,
    "before"?: doc, "after"?: doc}. Order is stable: removals/changes first in
    `before` order, then additions in `after` order.
    """
    before_map = {_key(p): p for p in before or []}
    after_map = {_key(p): p for p in after or []}
    diff: list[dict] = []
    for name, old in before_map.items():
        new = after_map.get(name)
        if new is None:
            diff.append({"change": "removed", "policy_name": name, "before": old.get("PolicyDocument")})
        elif old.get("PolicyDocument") != new.get("PolicyDocument"):
            diff.append(
                {
                    "change": "changed",
                    "policy_name": name,
                    "before": old.get("PolicyDocument"),
                    "after": new.get("PolicyDocument"),
                }
            )
    for name, new in after_map.items():
        if name not in before_map:
            diff.append({"change": "added", "policy_name": name, "after": new.get("PolicyDocument")})
    return diff
