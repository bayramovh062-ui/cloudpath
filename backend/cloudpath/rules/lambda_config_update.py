"""Rule: a non-admin principal can change the CONFIGURATION (but not the code) of a
Lambda function whose execution role is an administrator.

lambda:UpdateFunctionConfiguration lets the caller attach a layer, change the
handler or change environment variables. If the caller controls a layer, that is
enough to make the function run the caller's code with the execution role's
permissions, so it is as serious as UpdateFunctionCode even though the code
itself stays untouched. Teams that only block UpdateFunctionCode leave this
route open, which is why it has its own rule and its own finding.

A principal that can change both code and configuration is reported by
LAMBDA-CODE-UPDATE only, so one path is never counted twice in the risk score.
"""
from __future__ import annotations

from ..i18n import lang, pick
from ..graph import UPDATE_CODE, UPDATE_CONFIG
from ..parser import Account
from .base import guardrail_caveat, Finding, pretty_source
from .lambda_code_update import invoke_note, targets

RULE_ID = "LAMBDA-CONFIG-UPDATE"


def run(account: Account, graph) -> list[Finding]:
    findings: list[Finding] = []

    for t in targets(account, graph):
        if UPDATE_CODE in t.actions or UPDATE_CONFIG not in t.actions:
            continue  # the code rule already covers principals that can change the code

        if lang() == "en":
            story = (
                f"'{t.attacker.name}' is not an administrator and cannot change the code of "
                f"'{t.fn_name}', but it can change its configuration "
                f"({', '.join(pretty_source(s) for s in t.granted_by)}). Through configuration "
                f"changes the attacker can attach a layer they control or change the handler "
                f"and environment variables, so their code runs while the function code stays "
                f"untouched. The function runs with the '{t.role.name}' role, and that role "
                f"{t.role_desc}. So if this account's credentials are stolen, the attacker can "
                f"run code with the role's privileges and fully take over the account."
                f"{invoke_note(t)}"
            )
            recommendation = (
                f"1) Remove {UPDATE_CONFIG} for '{t.attacker.name}' or grant it only to the "
                f"deploy pipeline (CI role); blocking only {UPDATE_CODE} is not enough. "
                f"2) Restrict layer attachment with the lambda:Layer condition key to "
                f"approved layer ARNs only. "
                f"3) For the '{t.role.name}' execution role of '{t.fn_name}', replace "
                f"{', '.join(pretty_source(s) for s in t.admin_via)} with minimal permissions.{guardrail_caveat()}"
            )
            title = "Gain admin rights by changing Lambda configuration (layer, handler, env vars)"
        else:
            story = (
                f"«{t.attacker.name}» administrator deyil və «{t.fn_name}» funksiyasının kodunu "
                f"dəyişə bilmir, lakin onun konfiqurasiyasını dəyişə bilir "
                f"({', '.join(pretty_source(s) for s in t.granted_by)}). Konfiqurasiya dəyişdirilərək "
                f"funksiyaya hücumçunun idarə etdiyi layer əlavə etmək və ya handler və mühit "
                f"dəyişənlərini dəyişmək olar, beləliklə funksiyanın kodu toxunulmaz qalsa da "
                f"hücumçunun kodu icra olunur. Funksiya «{t.role.name}» roluyla işləyir və həmin rol "
                f"{t.role_desc}. Deməli, bu hesabın girişi oğurlanarsa, hücumçu rolun hüquqları ilə "
                f"kod icra edib hesabı tam ələ keçirə bilər."
                f"{invoke_note(t)}"
            )
            recommendation = (
                f"1) «{t.attacker.name}» üçün {UPDATE_CONFIG} icazəsini götürün və ya yalnız deploy "
                f"prosesinə (CI rolu) verin; yalnız {UPDATE_CODE} icazəsini bağlamaq kifayət deyil. "
                f"2) Layer əlavə etməyi lambda:Layer şərt açarı ilə yalnız təsdiqlənmiş layer "
                f"ARN-lərinə məhdudlaşdırın. "
                f"3) «{t.fn_name}» funksiyasının icra rolu «{t.role.name}» üçün "
                f"{', '.join(pretty_source(s) for s in t.admin_via)} əvəzinə minimal icazələr yazın."
                f"{guardrail_caveat()}"
            )
            title = "Lambda konfiqurasiyasını (layer, handler, mühit dəyişəni) dəyişərək admin hüququ əldə etmək"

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
                fix={
                    "kind": t.attacker.kind,
                    "name": t.attacker.name,
                    "deny_actions": [UPDATE_CONFIG],
                    "resources": [t.fn_arn],
                },
            )
        )

    findings.sort(key=lambda f: (f.attacker, f.path[1]))
    return findings
