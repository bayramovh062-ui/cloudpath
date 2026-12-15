"""Rule: PassRole + Lambda create/invoke with an administrator role.

A principal that may create and invoke Lambda functions and may pass an
administrator role (trusted by Lambda) to them can run code as that admin.
The rule is resource-aware: if iam:PassRole is limited to non-admin roles, or
no admin role trusts Lambda, there is no usable path and nothing is reported.
"""
from __future__ import annotations

from ..i18n import lang, pick
from ..parser import Account
from .base import guardrail_caveat, Finding, grant_sources, pretty_source

RULE_ID = "PASSROLE-LAMBDA"
LAMBDA_SERVICE = "lambda.amazonaws.com"


def run(account: Account, graph) -> list[Finding]:
    findings: list[Finding] = []
    principals = sorted((*account.users.values(), *account.roles.values()), key=lambda p: p.name)

    for p in principals:
        if p.is_admin:
            continue
        if not (p.can("lambda:CreateFunction", "*") and p.can("lambda:InvokeFunction", "*")):
            continue
        admin_roles = [
            r
            for r in account.roles.values()
            if r.is_effective_admin and LAMBDA_SERVICE in r.trusted and p.can("iam:PassRole", r.arn)
        ]
        if not admin_roles:
            continue

        role_names = ", ".join(f"«{r.name}»" for r in admin_roles)
        sources = sorted(
            {
                s
                for r in admin_roles
                for s in grant_sources(p, "iam:PassRole", r.arn)
            }
            | set(grant_sources(p, "lambda:CreateFunction", "*"))
            | set(grant_sources(p, "lambda:InvokeFunction", "*"))
        )
        if lang() == "en":
            story = (
                f"'{p.name}' is not an administrator, but it can create a new Lambda function, "
                f"pass an admin role ({role_names}) to it (iam:PassRole) and invoke the "
                f"function ({', '.join(pretty_source(s) for s in sources)}). Since the function "
                f"runs with admin privileges, if this account's credentials are stolen the "
                f"attacker can fully take over the account."
            )
            recommendation = (
                f"Restrict iam:PassRole for '{p.name}' to only the required, non-admin roles "
                f"(do not allow passing {role_names}). Quick guardrail: add an explicit Deny "
                f"on iam:PassRole for those roles.{guardrail_caveat()}"
            )
            title = "Run code with an admin role via iam:PassRole + Lambda"
        else:
            story = (
                f"«{p.name}» administrator deyil, lakin yeni Lambda funksiyası yarada, ona admin "
                f"rolunu ({role_names}) ötürə (iam:PassRole) və funksiyanı çağıra bilir "
                f"({', '.join(pretty_source(s) for s in sources)}). Funksiya admin hüquqları ilə "
                f"işləyəcəyi üçün, bu hesabın girişi oğurlanarsa, hücumçu hesabı tam ələ keçirə bilər."
            )
            recommendation = (
                f"«{p.name}» üçün iam:PassRole icazəsini yalnız lazım olan, admin olmayan rollara "
                f"məhdudlaşdırın ({role_names} rollarını ötürməyə icazə verməyin). Sürətli qoruyucu: "
                f"həmin rollar üçün iam:PassRole-a açıq Deny əlavə edin."
                f"{guardrail_caveat()}"
            )
            title = "iam:PassRole + Lambda ilə admin rolu ilə kod icra etmək"
        findings.append(
            Finding(
                rule_id=RULE_ID,
                title=title,
                severity="critical",
                attacker=p.name,
                path=[p.name, "iam:PassRole + Lambda", *[r.name for r in admin_roles]],
                story=story,
                recommendation=recommendation,
                evidence={"admin_roles": [r.arn for r in admin_roles], "granted_by": sources},
                fix={
                    "kind": p.kind,
                    "name": p.name,
                    "deny_actions": ["iam:PassRole"],
                    "resources": [r.arn for r in admin_roles],
                },
            )
        )
    return findings
