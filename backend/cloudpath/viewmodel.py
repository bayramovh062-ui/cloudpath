"""Turn analysis results into JSON-friendly structures for the web UI.

For every finding we also produce `replay`: the ordered steps of the attack, each
an edge (source -> target) with a short Azerbaijani caption. The frontend can use
it to animate the attack path and to highlight edges in the graph.
"""
from __future__ import annotations

from dataclasses import asdict

from .analyze import analyze
from .fixes import POLICY_NAME, fix_policy, verify
from .graph import build_graph
from .parser import Account, build_account
from .rules import RULE_COUNT
from .rules.base import Finding
from .scoring import risk_score, risk_score_note

OUTCOME_ID = "outcome:admin"


def _step(source: str, target: str, kind: str, text: str) -> dict:
    return {"source": source, "target": target, "type": kind, "text": text}


def _attacker_arn(account: Account, finding: Finding) -> str:
    kind = finding.fix.get("kind", "user")
    pool = account.users if kind == "user" else account.roles
    principal = pool.get(finding.attacker)
    return principal.arn if principal else finding.attacker


def finding_view(account: Account, finding: Finding, index: int) -> tuple[dict, list[dict]]:
    """Return (finding as dict with replay + policy, extra graph nodes it needs)."""
    fid = f"f{index + 1}"
    ev = finding.evidence
    attacker_arn = _attacker_arn(account, finding)
    perm_id = f"perm:{fid}"
    extra_nodes: list[dict] = []
    steps: list[dict] = []

    if finding.rule_id in ("LAMBDA-CODE-UPDATE", "LAMBDA-CONFIG-UPDATE"):
        fn_arn, role_arn = ev["function_arn"], ev["role_arn"]
        change = (
            "funksiyanın konfiqurasiyasını (layer, handler, mühit dəyişəni) dəyişir"
            if finding.rule_id == "LAMBDA-CONFIG-UPDATE"
            else "funksiyanın kodunu və ya konfiqurasiyasını dəyişir"
        )
        steps = [
            _step(attacker_arn, fn_arn, "can_update_code", f"«{finding.attacker}» {change}"),
            _step(fn_arn, role_arn, "runs_as", "Funksiya admin rolu ilə işləyir"),
            _step(role_arn, OUTCOME_ID, "is_admin",
                  "Dəyişdirilmiş kod admin hüquqları ilə icra olunur: hesab ələ keçirilir"),
        ]
    elif finding.rule_id == "PASSROLE-LAMBDA":
        extra_nodes.append({"id": perm_id, "label": finding.path[1], "kind": "permission", "admin": False})
        steps.append(
            _step(attacker_arn, perm_id, "has_permission",
                  f"«{finding.attacker}» yeni Lambda funksiyası yaradır")
        )
        for role_arn in ev["admin_roles"]:
            role = account.principal_by_arn(role_arn)
            role_name = role.name if role else role_arn
            steps.append(
                _step(perm_id, role_arn, "passes_role", f"Admin rolu «{role_name}» funksiyaya ötürülür")
            )
            steps.append(
                _step(role_arn, OUTCOME_ID, "is_admin",
                      "Funksiya admin hüquqları ilə işləyir: hesab ələ keçirilir")
            )
    elif finding.rule_id == "ASSUME-ROLE-CHAIN":
        # Replay is the real detected path: every hop (assume, code update,
        # runs_as, is_admin, ...) was recorded by the rule in evidence["hops"].
        # Malformed/missing hops yield no steps rather than fabricated ones.
        hops = ev.get("hops") if isinstance(ev, dict) else None
        if isinstance(hops, list):
            steps = [
                _step(h["source"], h["target"], h["type"], h["text"])
                for h in hops
                if isinstance(h, dict) and all(k in h for k in ("source", "target", "type", "text"))
            ]
    else:
        extra_nodes.append({"id": perm_id, "label": finding.path[1], "kind": "permission", "admin": False})
        steps = [
            _step(attacker_arn, perm_id, "has_permission",
                  f"«{finding.attacker}» {finding.path[1]} əməliyyatını icra edir"),
            _step(perm_id, OUTCOME_ID, "escalates", "Administrator hüququ əldə olunur"),
        ]

    view = asdict(finding)
    view["id"] = fid
    view["replay"] = steps
    view["policy"] = fix_policy(finding)
    return view, extra_nodes


def _graph_view(graph, finding_views: list[dict], extra_nodes: list[dict]) -> dict:
    attack_pairs = {(s["source"], s["target"]) for fv in finding_views for s in fv["replay"]}

    nodes: dict[str, dict] = {}
    for node_id, data in graph.nodes(data=True):
        nodes[node_id] = {
            "id": node_id,
            "label": data["name"],
            "kind": data["kind"],
            "admin": data["admin"],
        }

    edges: dict[tuple[str, str], dict] = {}
    for source, target, data in graph.edges(data=True):
        edges[(source, target)] = {
            "source": source,
            "target": target,
            "type": data["type"],
            "attack": (source, target) in attack_pairs,
        }

    if finding_views:
        nodes[OUTCOME_ID] = {"id": OUTCOME_ID, "label": "Administrator", "kind": "outcome", "admin": True}
        for node in extra_nodes:
            nodes[node["id"]] = node
        for fv in finding_views:
            for step in fv["replay"]:
                edges.setdefault(
                    (step["source"], step["target"]),
                    {"source": step["source"], "target": step["target"], "type": step["type"], "attack": True},
                )

    return {"nodes": list(nodes.values()), "edges": list(edges.values())}


def analyze_raw(raw: dict) -> dict:
    account = build_account(raw)
    graph = build_graph(account)
    findings = analyze(account)

    views: list[dict] = []
    extra_nodes: list[dict] = []
    for i, finding in enumerate(findings):
        view, nodes = finding_view(account, finding, i)
        views.append(view)
        extra_nodes += nodes

    by_severity: dict[str, int] = {}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1

    return {
        "summary": {
            "users": len(account.users),
            "roles": len(account.roles),
            "lambda_functions": len(account.functions),
            "findings": len(findings),
            "by_severity": by_severity,
            "risk_score": risk_score(findings),
            "rules_checked": RULE_COUNT,
            "risk_score_note": risk_score_note(RULE_COUNT),
        },
        "findings": views,
        "graph": _graph_view(graph, views, extra_nodes),
        "warnings": account.warnings,
    }


def _guardrails(fixed_raw: dict) -> list[dict]:
    out: list[dict] = []
    for detail_key, name_key, list_key, kind in (
        ("UserDetailList", "UserName", "UserPolicyList", "user"),
        ("RoleDetailList", "RoleName", "RolePolicyList", "role"),
    ):
        for entry in fixed_raw.get(detail_key, []):
            for policy in entry.get(list_key) or []:
                if policy.get("PolicyName") == POLICY_NAME:
                    out.append(
                        {
                            "principal": entry[name_key],
                            "kind": kind,
                            "policy_name": POLICY_NAME,
                            "policy": policy["PolicyDocument"],
                        }
                    )
    return out


def verify_raw(raw: dict) -> dict:
    result = verify(raw)
    before = analyze_raw(raw)
    after = analyze_raw(result["fixed_raw"])
    return {
        "before": before,
        "after": after,
        "score_before": result["score_before"],
        "score_after": result["score_after"],
        "paths_removed": len(result["before"]) - len(result["after"]),
        "guardrails": _guardrails(result["fixed_raw"]),
    }
