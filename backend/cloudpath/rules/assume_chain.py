"""Rule: multi-step privilege escalation through sts:AssumeRole.

Single-step rules look at one principal at a time. Real attacks chain steps that
each look harmless: a user may assume a deploy role, the deploy role may update a
Lambda function, the function runs as an administrator. This rule walks the whole
graph (see graph.py) and reports every principal that can reach administrator
through a chain that contains at least one sts:AssumeRole hop.

An assume edge exists only when BOTH sides agree (Account.can_assume): the role's
trust policy names the caller, and the caller's own policies do not block it.

How findings are keyed (this matters for verification): a chain is reported once
per FIRST assume edge on it (a -> b). The guardrail denies sts:AssumeRole for «a»
on role «b». Every chain from the attacker to administrator that uses at least one
assume hop has a first assume edge, and all first assume edges are denied, so one
round of fixes closes every chain this rule reports. Chains without an assume hop
(for example user -> Lambda -> admin role) belong to the single-step rules.

The sinks are effective-admin roles (full admin or full IAM control) and every
principal that another rule already reported as escalating in one step: if «X»
can assume «Y» and «Y» can put an admin policy on itself, «X» is one hop from admin.
"""
from __future__ import annotations

import networkx as nx

from ..graph import UPDATE_CODE
from ..parser import ASSUME_ROLE, Account
from .base import GUARDRAIL_CAVEAT, Finding

RULE_ID = "ASSUME-ROLE-CHAIN"
OUTCOME = "outcome:admin"
MAX_PREFIX_HOPS = 4  # lambda hops allowed before the first assume edge

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2}

_TRUST_TEXT = {
    "direct": "rolun etibar siyasəti bu hesabı birbaşa göstərir",
    "account": "rolun etibar siyasəti bütün hesaba etibar edir və bu hesabın sts:AssumeRole icazəsi var",
    "wildcard": "rolun etibar siyasəti hər kəsə açıqdır və bu hesabın sts:AssumeRole icazəsi var",
}


def _name(graph: nx.DiGraph, node: str) -> str:
    if node == OUTCOME:
        return "Administrator"
    return graph.nodes[node].get("name", node) if node in graph else node


def _hop(graph: nx.DiGraph, escalators: dict[str, Finding], u: str, v: str) -> dict:
    data = graph.edges[u, v]
    kind = data["type"]
    un, vn = _name(graph, u), _name(graph, v)
    if kind == "can_update_code":
        if UPDATE_CODE in data.get("actions", []):
            what = "kodunu və ya konfiqurasiyasını"
        else:
            what = "konfiqurasiyasını (layer, handler, mühit dəyişəni)"
        text = f"«{un}» «{vn}» funksiyasının {what} dəyişir"
    elif kind == "runs_as":
        text = f"«{un}» funksiyası «{vn}» rolu ilə işləyir"
    elif kind == "can_assume":
        text = f"«{un}» sts:AssumeRole ilə «{vn}» rolunu götürür ({_TRUST_TEXT[data['trust']]})"
    elif kind == "escalates":
        text = f"«{un}» özü administratora yüksələ bilir ({escalators[u].rule_id})"
    else:  # is_admin
        text = f"«{un}» rolu administrator hüquqlarına malikdir: hesab ələ keçirilir"
    return {"source": u, "target": v, "type": kind, "text": text}


def run(account: Account, graph: nx.DiGraph, prior: list[Finding]) -> list[Finding]:
    """`prior` = findings of the single-step rules (they define who escalates in one step)."""
    admin_roles = {r.arn for r in account.roles.values() if r.is_effective_admin}

    escalators: dict[str, Finding] = {}
    for f in prior:
        if not f.reaches_admin:
            continue  # monitoring-evasion / exposure findings are not admin paths
        pool = account.users if f.fix.get("kind") == "user" else account.roles
        p = pool.get(f.fix.get("name"))
        if p is None:
            continue
        best = escalators.get(p.arn)
        if best is None or _SEVERITY_RANK[f.severity] < _SEVERITY_RANK[best.severity]:
            escalators[p.arn] = f

    full = graph.copy()
    full.add_node(OUTCOME, kind="outcome", name="Administrator", admin=True)
    for arn in sorted(admin_roles):
        full.add_edge(arn, OUTCOME, type="is_admin")

    # A principal reported by a single-step rule can reach admin in one step, but
    # HOW it gets there matters for the replay: if the real graph already has a
    # path (e.g. deploy role -> Lambda -> admin role), the tail must show those
    # actual hops. The synthetic "escalates" edge is only added when no real
    # path exists (permission-based escalations like iam:PutUserPolicy have no
    # graph representation).
    real = nx.subgraph_view(
        full, filter_edge=lambda u, v: full.edges[u, v]["type"] not in ("can_assume", "escalates")
    )
    for arn, f in escalators.items():
        if full.has_edge(arn, OUTCOME) or nx.has_path(real, arn, OUTCOME):
            continue
        full.add_edge(arn, OUTCOME, type="escalates")

    no_assume = nx.subgraph_view(
        full, filter_edge=lambda u, v: full.edges[u, v]["type"] != "can_assume"
    )

    attackers = sorted(
        (*account.users.values(), *account.roles.values()), key=lambda p: (p.kind, p.name)
    )
    findings: list[Finding] = []

    for attacker in attackers:
        if attacker.is_effective_admin or attacker.arn not in full:
            continue
        reach = nx.single_source_shortest_path(no_assume, attacker.arn, cutoff=MAX_PREFIX_HOPS)
        for a_arn, prefix in sorted(reach.items()):
            a = account.principal_by_arn(a_arn)
            if a is None or a.is_effective_admin:
                continue
            for _, b_arn, edge in sorted(full.out_edges(a_arn, data=True), key=lambda e: e[1]):
                if edge["type"] != "can_assume" or b_arn in prefix:
                    continue
                b = account.principal_by_arn(b_arn)
                if b is None:
                    continue

                if b_arn in admin_roles:
                    tail = [b_arn, OUTCOME]
                else:
                    blocked = set(prefix)
                    view = nx.subgraph_view(full, filter_node=lambda n: n not in blocked)
                    try:
                        tail = nx.shortest_path(view, b_arn, OUTCOME)
                    except (nx.NetworkXNoPath, nx.NodeNotFound):
                        continue

                nodes = [*prefix, *tail]
                hops = [_hop(full, escalators, u, v) for u, v in zip(nodes, nodes[1:])]
                last_from = nodes[-2]
                ends_via = escalators[last_from] if last_from in escalators and last_from not in admin_roles else None
                severity = ends_via.severity if ends_via else "critical"

                chain = " → ".join(_name(full, n) for n in nodes)
                steps = len(hops)
                if a.arn == attacker.arn:
                    where = f"«{attacker.name}»"
                    fix_note = (
                        f"«{a.name}» üçün «{b.name}» rolunu götürmək icazəsini (sts:AssumeRole) "
                        f"götürün və ya «{b.name}» rolunun etibar siyasətindən (trust) bu hesabı çıxarın."
                    )
                else:
                    where = f"«{attacker.name}» (əvvəl «{a.name}» rolunun icazələrinə çatır)"
                    fix_note = (
                        f"«{a.name}» rolu üçün «{b.name}» rolunu götürmək icazəsini (sts:AssumeRole) "
                        f"götürün və ya «{b.name}» rolunun etibar siyasətindən (trust) «{a.name}» rolunu çıxarın."
                    )
                story = (
                    f"{where} administrator deyil, lakin {steps} addımda administratora çata bilir: {chain}. "
                    f"Hər addım təkbaşına zərərsiz görünə bilər, lakin birlikdə yol yaradır. İlk "
                    f"götürmə addımı: «{a.name}» → «{b.name}» ({_TRUST_TEXT[edge['trust']]}). "
                    f"Deməli, bu hesabın girişi oğurlanarsa, hücumçu rolları ardıcıl götürüb "
                    f"hesabı tam ələ keçirə bilər."
                )
                recommendation = (
                    f"1) {fix_note} "
                    f"2) Etibar siyasətini konkret istifadəçi və rollara məhdudlaşdırın, mümkünsə "
                    f"şərt (məsələn MFA) əlavə edin; bütün hesaba etibar etməkdən çəkinin. "
                    f"Sürətli qoruyucu: «{a.name}» hesabına «{b.name}» üçün sts:AssumeRole-a açıq "
                    f"Deny əlavə edin."
                    f"{GUARDRAIL_CAVEAT}"
                )
                findings.append(
                    Finding(
                        rule_id=RULE_ID,
                        title="Rol götürmə zənciri (sts:AssumeRole) ilə admin hüququ əldə etmək",
                        severity=severity,
                        attacker=attacker.name,
                        path=[_name(full, n) for n in nodes],
                        story=story,
                        recommendation=recommendation,
                        evidence={
                            "hops": hops,
                            "steps": steps,
                            "first_assume": {"from": a.arn, "to": b.arn, "trust": edge["trust"]},
                            "ends_via": ends_via.rule_id if ends_via else "admin-role",
                        },
                        fix={
                            "kind": a.kind,
                            "name": a.name,
                            "deny_actions": [ASSUME_ROLE],
                            "resources": [b.arn],
                        },
                    )
                )
    return findings
