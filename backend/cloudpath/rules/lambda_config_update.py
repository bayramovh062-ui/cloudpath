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

from ..graph import UPDATE_CODE, UPDATE_CONFIG
from ..parser import Account
from .base import GUARDRAIL_CAVEAT, Finding, pretty_source
from .lambda_code_update import invoke_note, targets

RULE_ID = "LAMBDA-CONFIG-UPDATE"


def run(account: Account, graph) -> list[Finding]:
    findings: list[Finding] = []

    for t in targets(account, graph):
        if UPDATE_CODE in t.actions or UPDATE_CONFIG not in t.actions:
            continue  # the code rule already covers principals that can change the code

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
            f"{GUARDRAIL_CAVEAT}"
        )

        findings.append(
            Finding(
                rule_id=RULE_ID,
                title="Lambda konfiqurasiyasını (layer, handler, mühit dəyişəni) dəyişərək admin hüququ əldə etmək",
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
