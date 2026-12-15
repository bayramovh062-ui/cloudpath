"""Rule: a non-admin principal can change the code of a Lambda function whose
execution role is an administrator.

Whoever can replace the function's code (lambda:UpdateFunctionCode) can run
arbitrary API calls with the execution role's permissions. This variant was used
in a 2026 AWS intrusion analysed by Sysdig (privilege escalation through Lambda
code injection).

The configuration-only variant (lambda:UpdateFunctionConfiguration without
UpdateFunctionCode) is a separate rule, see lambda_config_update.py. A principal
that holds both is reported once, here, and the guardrail denies both actions.

The target role counts when it is an administrator or has full IAM control (iam:*),
because full IAM control lets the role make itself administrator.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..graph import INVOKE, UPDATE_CODE, UPDATE_CONFIG
from ..i18n import lang, pick
from ..parser import Account, Principal
from .base import guardrail_caveat, Finding, grant_sources, pretty_source

RULE_ID = "LAMBDA-CODE-UPDATE"


@dataclass(frozen=True)
class LambdaTarget:
    """One (attacker, function, execution role) combination that is usable for escalation."""

    attacker: Principal
    fn_arn: str
    fn_name: str
    role: Principal
    actions: list[str]  # which of UPDATE_CODE / UPDATE_CONFIG the attacker holds on the function
    granted_by: list[str]
    can_invoke: bool

    @property
    def admin_via(self) -> list[str]:
        return sorted({s.source for s in self.role.statements if s.is_effective_admin})

    @property
    def role_desc(self) -> str:
        if lang() == "en":
            if self.role.is_admin:
                return "has full administrator privileges"
            return "has full control over IAM (can make itself an administrator)"
        if self.role.is_admin:
            return "tam administrator hüququna malikdir"
        return "IAM üzərində tam səlahiyyətə malikdir (özünü administratora çevirə bilər)"

    def evidence(self) -> dict:
        return {
            "granted_by": self.granted_by,
            "granted_actions": self.actions,
            "role_admin_via": self.admin_via,
            "can_invoke_directly": self.can_invoke,
            "function_arn": self.fn_arn,
            "role_arn": self.role.arn,
        }


def targets(account: Account, graph) -> list[LambdaTarget]:
    """Every non-admin principal that can change an admin-role Lambda, with how it can."""
    found: list[LambdaTarget] = []

    for fn_arn, role_arn, edge in graph.edges(data=True):
        if edge["type"] != "runs_as":
            continue
        role = account.principal_by_arn(role_arn)
        if role is None or not role.is_effective_admin:
            continue

        fn_name = graph.nodes[fn_arn]["name"]
        for src, _, in_edge in graph.in_edges(fn_arn, data=True):
            if in_edge["type"] != "can_update_code":
                continue
            attacker = account.principal_by_arn(src)
            if attacker is None or attacker.is_admin:
                continue

            actions = in_edge.get("actions", [UPDATE_CODE])
            granted_by = sorted({s for a in actions for s in grant_sources(attacker, a, fn_arn)})
            found.append(
                LambdaTarget(
                    attacker=attacker,
                    fn_arn=fn_arn,
                    fn_name=fn_name,
                    role=role,
                    actions=actions,
                    granted_by=granted_by,
                    can_invoke=attacker.can(INVOKE, fn_arn),
                )
            )
    return found


def invoke_note(t: LambdaTarget) -> str:
    if t.can_invoke:
        return ""
    return pick(
        " Funksiyanı birbaşa çağırmaq icazəsi yoxdur, amma funksiya hadisə və ya "
        "cədvəllə işə düşürsə, dəyişdirilmiş kod yenə icra olunacaq.",
        " There is no direct invoke permission, but if the function is triggered "
        "by an event or schedule, the modified code will still run.",
    )


def _what(actions: list[str]) -> str:
    if lang() == "en":
        if UPDATE_CONFIG in actions:
            return "code and configuration (e.g. attaching a layer)"
        return "code"
    if UPDATE_CONFIG in actions:
        return "kodunu və konfiqurasiyasını (məsələn, layer əlavə etməyi)"
    return "kodunu"


def run(account: Account, graph) -> list[Finding]:
    findings: list[Finding] = []

    for t in targets(account, graph):
        if UPDATE_CODE not in t.actions:
            continue  # configuration-only access: lambda_config_update.py

        if lang() == "en":
            story = (
                f"'{t.attacker.name}' is not an administrator, but it can change the "
                f"{_what(t.actions)} of the '{t.fn_name}' function "
                f"({', '.join(pretty_source(s) for s in t.granted_by)}). "
                f"That function runs with the '{t.role.name}' role, and that role "
                f"{t.role_desc}. So if this account's credentials are stolen, the attacker "
                f"can plant their own code in the function, run it with the role's "
                f"privileges and fully take over the account. "
                f"A similar path was used in an AWS intrusion analysed by Sysdig in 2026."
                f"{invoke_note(t)}"
            )
            recommendation = (
                f"1) Remove {UPDATE_CODE} and {UPDATE_CONFIG} for '{t.attacker.name}' or "
                f"grant them only to the deploy pipeline (CI role). "
                f"2) For the '{t.role.name}' execution role of '{t.fn_name}', replace "
                f"{', '.join(pretty_source(s) for s in t.admin_via)} with the minimal "
                f"permissions the function actually needs.{guardrail_caveat()}"
            )
            title = "Gain admin rights by changing Lambda code or configuration"
        else:
            story = (
                f"«{t.attacker.name}» administrator deyil, lakin «{t.fn_name}» funksiyasının "
                f"{_what(t.actions)} dəyişə bilir ({', '.join(pretty_source(s) for s in t.granted_by)}). "
                f"Bu funksiya «{t.role.name}» roluyla işləyir və həmin rol {t.role_desc}. "
                f"Deməli, bu hesabın girişi oğurlanarsa, hücumçu funksiyaya öz kodunu "
                f"yerləşdirib rolun hüquqları ilə icra edə və hesabı tam ələ keçirə bilər. "
                f"Oxşar yol 2026-cı ildə Sysdig-in təhlil etdiyi AWS hücumunda istifadə olunub."
                f"{invoke_note(t)}"
            )
            recommendation = (
                f"1) «{t.attacker.name}» üçün {UPDATE_CODE} və {UPDATE_CONFIG} icazələrini "
                f"götürün və ya yalnız deploy prosesinə (CI rolu) verin. "
                f"2) «{t.fn_name}» funksiyasının icra rolu «{t.role.name}» üçün "
                f"{', '.join(pretty_source(s) for s in t.admin_via)} əvəzinə funksiyanın real "
                f"ehtiyacı olan minimal icazələri yazın."
                f"{guardrail_caveat()}"
            )
            title = "Lambda kodunu və ya konfiqurasiyasını dəyişərək admin hüququ əldə etmək"

        findings.append(
            Finding(
                rule_id=RULE_ID,
                title=title,
                severity="critical",
                attacker=t.attacker.name,
                path=[t.attacker.name, t.fn_name, t.role.name],
                story=story,
                recommendation=recommendation,
                evidence=t.evidence(),
                # Deny both: blocking only UpdateFunctionCode would leave the
                # configuration (layer) route open.
                fix={
                    "kind": t.attacker.kind,
                    "name": t.attacker.name,
                    "deny_actions": [UPDATE_CODE, UPDATE_CONFIG],
                    "resources": [t.fn_arn],
                },
            )
        )

    findings.sort(key=lambda f: (f.attacker, f.path[1]))
    return findings
