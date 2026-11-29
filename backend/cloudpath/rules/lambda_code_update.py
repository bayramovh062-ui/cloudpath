"""Rule: a non-admin principal can change the code of a Lambda function whose
execution role is an administrator.

Whoever can replace the function's code can run arbitrary API calls with the
administrator role's permissions. The same path was used in a 2026 AWS intrusion
analysed by Sysdig (privilege escalation through Lambda code injection).
"""
from __future__ import annotations

from ..graph import INVOKE, UPDATE_CODE
from ..parser import Account
from .base import Finding, grant_sources, pretty_source

RULE_ID = "LAMBDA-CODE-UPDATE"


def run(account: Account, graph) -> list[Finding]:
    findings: list[Finding] = []

    for fn_arn, role_arn, edge in graph.edges(data=True):
        if edge["type"] != "runs_as":
            continue
        role = account.principal_by_arn(role_arn)
        if role is None or not role.is_admin:
            continue

        fn_name = graph.nodes[fn_arn]["name"]
        admin_via = sorted({s.source for s in role.statements if s.is_admin})

        for src, _, in_edge in graph.in_edges(fn_arn, data=True):
            if in_edge["type"] != "can_update_code":
                continue
            attacker = account.principal_by_arn(src)
            if attacker is None or attacker.is_admin:
                continue

            granted_by = grant_sources(attacker, UPDATE_CODE, fn_arn)
            can_invoke = attacker.can(INVOKE, fn_arn)

            story = (
                f"«{attacker.name}» administrator deyil, lakin «{fn_name}» funksiyasının kodunu "
                f"dəyişə bilir ({', '.join(pretty_source(s) for s in granted_by)}). Bu funksiya "
                f"«{role.name}» roluyla işləyir və həmin rol tam administrator hüququna malikdir. "
                f"Deməli, bu hesabın girişi oğurlanarsa, hücumçu funksiyanın koduna öz əmrlərini "
                f"yazıb admin rolunun hüquqları ilə icra edə və hesabı tam ələ keçirə bilər. "
                f"Oxşar yol 2026-cı ildə Sysdig-in təhlil etdiyi AWS hücumunda istifadə olunub."
            )
            if not can_invoke:
                story += (
                    " Funksiyanı birbaşa çağırmaq icazəsi yoxdur, amma funksiya hadisə və ya "
                    "cədvəllə işə düşürsə, dəyişdirilmiş kod yenə icra olunacaq."
                )

            recommendation = (
                f"1) «{attacker.name}» üçün lambda:UpdateFunctionCode icazəsini götürün və ya "
                f"yalnız deploy prosesinə (CI rolu) verin. "
                f"2) «{fn_name}» funksiyasının icra rolu «{role.name}» üçün "
                f"{', '.join(pretty_source(s) for s in admin_via)} əvəzinə funksiyanın real "
                f"ehtiyacı olan minimal icazələri yazın."
            )

            findings.append(
                Finding(
                    rule_id=RULE_ID,
                    title="Lambda kodunu dəyişərək admin hüququ əldə etmək",
                    severity="critical",
                    attacker=attacker.name,
                    path=[attacker.name, fn_name, role.name],
                    story=story,
                    recommendation=recommendation,
                    evidence={
                        "granted_by": granted_by,
                        "role_admin_via": admin_via,
                        "can_invoke_directly": can_invoke,
                        "function_arn": fn_arn,
                        "role_arn": role_arn,
                    },
                    fix={
                        "kind": attacker.kind,
                        "name": attacker.name,
                        "deny_actions": [UPDATE_CODE],
                        "resources": [fn_arn],
                    },
                )
            )

    findings.sort(key=lambda f: (f.attacker, f.path[1]))
    return findings
