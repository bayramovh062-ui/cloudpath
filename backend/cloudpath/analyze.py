"""Run all rules against an IAM export and print the findings.

usage: python -m cloudpath.analyze <iam-export.json>
"""
from __future__ import annotations

import sys

from .graph import build_graph
from .parser import Account, load_account
from .rules import RULES
from .rules.base import Finding


def analyze(account: Account) -> list[Finding]:
    graph = build_graph(account)
    findings: list[Finding] = []
    for rule in RULES:
        findings += rule(account, graph)
    return findings


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m cloudpath.analyze <iam-export.json>")
        return 2
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    findings = analyze(load_account(argv[1]))
    print(f"CloudPath: {len(findings)} finding(s)")
    for f in findings:
        print(f"\n[{f.severity.upper()}] {f.rule_id}: {' -> '.join(f.path)}")
        print(f"  {f.title}")
        print(f"  {f.story}")
        print(f"  Düzəliş: {f.recommendation}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
