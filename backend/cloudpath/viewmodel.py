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
from .i18n import lang, pick
from .policy_diff import diff_policies
from .rules import RULE_COUNT
from .rules.base import Finding
from .scoring import raw_score, risk_score, risk_score_note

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
        change = pick(
            "funksiyanın konfiqurasiyasını (layer, handler, mühit dəyişəni) dəyişir"
            if finding.rule_id == "LAMBDA-CONFIG-UPDATE"
            else "funksiyanın kodunu və ya konfiqurasiyasını dəyişir",
            "changes the function's configuration (layer, handler, environment variables)"
            if finding.rule_id == "LAMBDA-CONFIG-UPDATE"
            else "changes the function's code or configuration",
        )
        steps = [
            _step(attacker_arn, fn_arn, "can_update_code", pick(
                f"«{finding.attacker}» {change}",
                f"'{finding.attacker}' {change}",
            )),
            _step(fn_arn, role_arn, "runs_as", pick(
                "Funksiya admin rolu ilə işləyir",
                "The function runs with an admin role",
            )),
            _step(role_arn, OUTCOME_ID, "is_admin", pick(
                "Dəyişdirilmiş kod admin hüquqları ilə icra olunur: hesab ələ keçirilir",
                "The modified code runs with admin privileges: the account is taken over",
            )),
        ]
    elif finding.rule_id == "PASSROLE-LAMBDA":
        extra_nodes.append({"id": perm_id, "label": finding.path[1], "kind": "permission", "admin": False})
        steps.append(
            _step(attacker_arn, perm_id, "has_permission", pick(
                f"«{finding.attacker}» yeni Lambda funksiyası yaradır",
                f"'{finding.attacker}' creates a new Lambda function",
            ))
        )
        for role_arn in ev["admin_roles"]:
            role = account.principal_by_arn(role_arn)
            role_name = role.name if role else role_arn
            steps.append(
                _step(perm_id, role_arn, "passes_role", pick(
                    f"Admin rolu «{role_name}» funksiyaya ötürülür",
                    f"The admin role '{role_name}' is passed to the function",
                ))
            )
            steps.append(
                _step(role_arn, OUTCOME_ID, "is_admin", pick(
                    "Funksiya admin hüquqları ilə işləyir: hesab ələ keçirilir",
                    "The function runs with admin privileges: the account is taken over",
                ))
            )
    elif finding.rule_id == "PASSROLE-EC2":
        extra_nodes.append({"id": perm_id, "label": finding.path[1], "kind": "permission", "admin": False})
        steps.append(
            _step(attacker_arn, perm_id, "has_permission", pick(
                f"«{finding.attacker}» EC2 instansı işə salır və admin rolunu ötürür (iam:PassRole)",
                f"'{finding.attacker}' launches an EC2 instance and passes an admin role (iam:PassRole)",
            ))
        )
        for role_arn in ev["role_arns"]:
            role = account.principal_by_arn(role_arn)
            role_name = role.name if role else role_arn
            steps.append(
                _step(perm_id, role_arn, "passes_role", pick(
                    f"Admin rolu «{role_name}» instans profilinə ötürülür (EC2 etibar edir)",
                    f"The admin role '{role_name}' is passed to the instance profile (EC2 trusts it)",
                ))
            )
            steps.append(
                _step(role_arn, OUTCOME_ID, "is_admin", pick(
                    "Instans admin hüquqları ilə işləyir: hesab ələ keçirilir",
                    "The instance runs with admin privileges: the account is taken over",
                ))
            )
    elif finding.rule_id == "CLOUDTRAIL-EVASION":
        service_id = "service:cloudtrail"
        extra_nodes.append({"id": perm_id, "label": ", ".join(ev.get("actions", [])), "kind": "permission", "admin": False})
        extra_nodes.append({"id": service_id, "label": "CloudTrail", "kind": "group", "admin": False})
        what = (" və " if lang() == "az" else ", ").join(ev.get("actions", []))
        steps = [
            _step(attacker_arn, perm_id, "has_permission", pick(
                f"«{finding.attacker}» {what} icra edə bilir",
                f"'{finding.attacker}' can perform {what}",
            )),
            _step(perm_id, service_id, "disables_monitoring", pick(
                "CloudTrail jurnalı dayandırılır və ya silinir — hücum izləri itir",
                "The CloudTrail log is stopped or deleted — attack traces are lost",
            )),
        ]
    elif finding.rule_id == "LAMBDA-ENV-SECRETS":
        secret_id = f"secret:{fid}"
        extra_nodes.append({"id": secret_id, "label": pick("Həssas mühit dəyişəni", "Sensitive environment variable"), "kind": "permission", "admin": False})
        names = ("», «" if lang() == "az" else "', '").join(ev.get("variables", []))
        steps = [
            _step(ev["function_arn"], secret_id, "has_secret_env", pick(
                f"«{ev.get('function_name', finding.attacker)}» funksiyasının mühit dəyişəni "
                f"«{names}» potensial sirr adlandırır (dəyərlər göstərilmir)",
                f"The '{ev.get('function_name', finding.attacker)}' function's environment "
                f"variable '{names}' looks like a potential secret (values are not shown)",
            )),
        ]
    elif finding.rule_id == "S3-PUBLIC-BUCKET":
        exposure_id = f"exposure:{fid}"
        extra_nodes.append({"id": exposure_id, "label": pick("İctimai giriş", "Public access"), "kind": "permission", "admin": False})
        reasons = "; ".join(ev.get("reasons", []))
        steps = [
            _step(ev["bucket_arn"], exposure_id, "public_access", pick(
                f"«{ev.get('bucket', finding.attacker)}» bucket-i ictimai ola bilər: {reasons}",
                f"The '{ev.get('bucket', finding.attacker)}' bucket may be public: {reasons}",
            )),
        ]
    elif finding.rule_id == "EC2-IMDSV1":
        exposure_id = f"exposure:{fid}"
        extra_nodes.append({"id": exposure_id, "label": "IMDSv1", "kind": "permission", "admin": False})
        steps = [
            _step(ev["instance_id"], exposure_id, "imdsv1_enabled", pick(
                f"«{ev.get('instance_id')}» instansında HttpTokens=optional: IMDSv1 aktivdir, "
                "SSRF ilə instans rolunun açarları oğurlana bilər",
                f"Instance '{ev.get('instance_id')}' has HttpTokens=optional: IMDSv1 is active, "
                "an SSRF could steal the instance role's credentials",
            )),
        ]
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
            _step(attacker_arn, perm_id, "has_permission", pick(
                f"«{finding.attacker}» {finding.path[1]} əməliyyatını icra edir",
                f"'{finding.attacker}' can perform the {finding.path[1]} operation",
            )),
            _step(perm_id, OUTCOME_ID, "escalates", pick(
                "Administrator hüququ əldə olunur",
                "Administrator privileges are obtained",
            )),
        ]

    view = asdict(finding)
    view["id"] = fid
    view["replay"] = steps
    # Manual-remediation findings carry no guardrail: policy stays null rather
    # than fabricating a Deny that cannot fix the underlying configuration.
    view["policy"] = fix_policy(finding) if finding.fix else None
    view["manual_remediation"] = not finding.fix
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
        nodes[OUTCOME_ID] = {"id": OUTCOME_ID, "label": pick("Administrator", "Administrator"), "kind": "outcome", "admin": True}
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
            "raw_score": raw_score(findings),
            "rules_checked": RULE_COUNT,
            "risk_score_note": risk_score_note(RULE_COUNT),
        },
        "findings": views,
        "graph": _graph_view(graph, views, extra_nodes),
        "warnings": account.warnings,
    }


def _inline_policies(raw: dict, kind: str, name: str) -> list[dict]:
    detail_key, name_key, list_key = (
        ("UserDetailList", "UserName", "UserPolicyList")
        if kind == "user"
        else ("RoleDetailList", "RoleName", "RolePolicyList")
    )
    for entry in raw.get(detail_key, []):
        if entry.get(name_key) == name:
            return [
                {"PolicyName": p.get("PolicyName"), "PolicyDocument": p.get("PolicyDocument")}
                for p in entry.get(list_key) or []
            ]
    return []


def _guardrails(raw: dict, fixed_raw: dict) -> list[dict]:
    out: list[dict] = []
    for detail_key, name_key, list_key, kind in (
        ("UserDetailList", "UserName", "UserPolicyList", "user"),
        ("RoleDetailList", "RoleName", "RolePolicyList", "role"),
    ):
        for entry in fixed_raw.get(detail_key, []):
            for policy in entry.get(list_key) or []:
                if policy.get("PolicyName") == POLICY_NAME:
                    after = _inline_policies(fixed_raw, kind, entry[name_key])
                    before = _inline_policies(raw, kind, entry[name_key])
                    out.append(
                        {
                            "principal": entry[name_key],
                            "kind": kind,
                            "policy_name": POLICY_NAME,
                            "policy": policy["PolicyDocument"],
                            "diff": diff_policies(before, after),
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
        "guardrails": _guardrails(raw, result["fixed_raw"]),
    }
