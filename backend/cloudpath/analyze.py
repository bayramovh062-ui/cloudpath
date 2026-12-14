"""Run all rules against an IAM export and print the findings.

usage: python -m cloudpath.analyze <iam-export.json> [--verify]

--verify also applies the generated guardrails and re-runs the analysis,
showing that the attack paths disappear and how the risk score changes.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from .graph import build_graph
from .parser import Account, build_account
from .rules import RULES
from .rules.assume_chain import run as run_assume_chains
from .rules.base import Finding
from .scoring import risk_score


def analyze(account: Account) -> list[Finding]:
    graph = build_graph(account)
    findings: list[Finding] = []
    for rule in RULES:
        findings += rule(account, graph)
    # Multi-step AssumeRole chains need the single-step findings as input
    # (they define which principals can already escalate in one step).
    findings += run_assume_chains(account, graph, findings)
    findings.sort(key=lambda f: (f.attacker, f.rule_id, f.path))
    return findings


def _print_finding(f: Finding) -> None:
    print(f"\n[{f.severity.upper()}] {f.rule_id}: {' -> '.join(f.path)}")
    print(f"  {f.title}")
    print(f"  {f.story}")
    print(f"  Düzəliş: {f.recommendation}")


def main(argv: list[str]) -> int:
    args = argv[1:]
    verify_flag = "--verify" in args
    paths = [a for a in args if not a.startswith("--")]
    if len(paths) != 1:
        print("usage: python -m cloudpath.analyze <iam-export.json> [--verify]")
        return 2
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    raw = json.loads(Path(paths[0]).read_text(encoding="utf-8"))
    findings = analyze(build_account(raw))
    print(f"CloudPath: {len(findings)} finding(s), risk score {risk_score(findings)}")
    for f in findings:
        _print_finding(f)

    if verify_flag:
        from .fixes import verify

        result = verify(raw)
        print("\n--- Düzəlişdən sonra yoxlama ---")
        print(
            f"Risk balı: {result['score_before']} -> {result['score_after']}; "
            f"qalan tapıntı: {len(result['after'])}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
