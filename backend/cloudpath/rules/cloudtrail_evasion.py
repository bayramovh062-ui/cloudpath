"""Rule: a non-admin principal can stop or delete CloudTrail logging.

This is a security-monitoring/evasion risk, NOT a privilege-escalation path:
the principal does not gain administrator rights, it removes the evidence that
an attack is happening. It is therefore reported separately, does not reach
the admin outcome in the replay, and is excluded from AssumeRole chain
analysis (reaches_admin=False).

The guardrail denies exactly the actions found, so verify() can prove the
permission is gone.
"""
from __future__ import annotations

from ..i18n import lang, pick
from ..parser import Account
from .base import guardrail_caveat, Finding, grant_sources, pretty_source

RULE_ID = "CLOUDTRAIL-EVASION"
ACTIONS = ("cloudtrail:StopLogging", "cloudtrail:DeleteTrail")

_ACTION_TEXT = {
    "az": {
        "cloudtrail:StopLogging": "jurnalın yazılmasını dayandıra (StopLogging)",
        "cloudtrail:DeleteTrail": "jurnalın özünü poza bilər (DeleteTrail)",
    },
    "en": {
        "cloudtrail:StopLogging": "stop the trail from recording (StopLogging)",
        "cloudtrail:DeleteTrail": "delete the trail itself (DeleteTrail)",
    },
}


def run(account: Account, graph) -> list[Finding]:
    findings: list[Finding] = []
    principals = sorted((*account.users.values(), *account.roles.values()), key=lambda p: p.name)

    for p in principals:
        if p.is_admin:
            continue
        found = [a for a in ACTIONS if p.can(a, "*")]
        if not found:
            continue

        sources = sorted({s for a in found for s in grant_sources(p, a, "*")})
        what = (" and " if lang() == "en" else " və ").join(_ACTION_TEXT[lang()][a] for a in found)
        if lang() == "en":
            story = (
                f"'{p.name}' is not an administrator, but it holds permission to "
                f"{what} on CloudTrail ({', '.join(pretty_source(s) for s in sources)}). "
                f"This does not grant admin rights directly, but after the attacker takes "
                f"over the account it lets them switch off detection — the evidence of "
                f"the attack is lost. This is a monitoring-evasion risk, not privilege "
                f"escalation."
            )
            recommendation = (
                f"Remove {', '.join(found)} for '{p.name}' or restrict it to the specific "
                f"trail it needs (Resource); most users never need these permissions. "
                f"Quick guardrail: add an explicit Deny policy for those actions "
                f"(CloudPath generates it).{guardrail_caveat()}"
            )
            title = "Stop or delete CloudTrail logging"
        else:
            story = (
                f"«{p.name}» administrator deyil, lakin CloudTrail üzərində "
                f"{what} icazəsinə sahibdir ({', '.join(pretty_source(s) for s in sources)}). "
                f"Bu, birbaşa admin hüququ vermir, amma hücumçunun hesabı ələ keçirdikdən "
                f"sonra aşkar izləməni söndürməsinə imkan verir — yəni hücumun sübutları "
                f"itirilir. Bu, icazə yüksəlməsi deyil, monitorinqin pozulması riskidir."
            )
            recommendation = (
                f"«{p.name}» üçün {', '.join(found)} icazəsini götürün və ya yalnız "
                f"lazım olan konkret jurnala (Resource) məhdudlaşdırın; əksər istifadəçilərə "
                f"bu icazələr ümumiyyətlə lazım olmur. Sürətli qoruyucu: həmin "
                f"əməliyyatlara açıq Deny siyasəti əlavə edin (CloudPath bunu yaradır)."
                f"{guardrail_caveat()}"
            )
            title = "CloudTrail monitorinqini dayandırmaq və ya jurnalı silmək"
        findings.append(
            Finding(
                rule_id=RULE_ID,
                title=title,
                severity="high",
                attacker=p.name,
                path=[p.name, "cloudtrail", "monitorinqin pozulması"],
                story=story,
                recommendation=recommendation,
                evidence={"actions": found, "granted_by": sources},
                fix={
                    "kind": p.kind,
                    "name": p.name,
                    "deny_actions": found,
                    "resources": ["*"],
                },
                reaches_admin=False,
            )
        )
    return findings
