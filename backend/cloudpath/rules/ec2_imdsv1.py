"""Rule: EC2 instances where IMDSv1 is permitted (HttpTokens = "optional").

Reads `describe-instances` data (`Reservations[].Instances[]`).

- HttpTokens == "optional"  -> IMDSv1 allowed -> finding.
- HttpTokens == "required"   -> IMDSv2 enforced -> silent.
- Field missing / null / unknown -> SILENT. The rule never guesses the
  configuration from unrelated fields.

This is MANUAL remediation: switching to IMDSv2 is an instance metadata
change, not an IAM policy change, so no guardrail is generated and verify()
cannot close the finding.
"""
from __future__ import annotations

from ..parser import Account
from .base import Finding

RULE_ID = "EC2-IMDSV1"


def run(account: Account, graph) -> list[Finding]:
    findings: list[Finding] = []

    for instance in account.instances:
        if instance.http_tokens != "optional":
            continue
        findings.append(
            Finding(
                rule_id=RULE_ID,
                title="IMDSv1 icazəli EC2 instansı (HttpTokens=optional)",
                severity="high",
                attacker=instance.id,
                path=[instance.id, "IMDSv1", "instans rolunun açarlarının oğurlanması riski"],
                story=(
                    f"«{instance.id}» instansında MetadataOptions.HttpTokens "
                    f"\"optional\"-dır, yəni IMDSv1 cavab verir. SSRF boşluğu olan "
                    f"hər hansı bir servis və ya zənif veb səhifə instansın "
                    f"metadata servisindən instans rolunun müvəqqəti təhlükəsizlik "
                    f"açarlarını (və istifadəçi məlumatlarını) oğurlaya bilər. "
                    f"HttpTokens=\"required\" (IMDSv2) bu hücumu/session hijacking-i "
                    f"çətinləşdirir."
                ),
                recommendation=(
                    "Manual remediation: 1) Instansın metadata options-unu "
                    "HttpTokens=required edin (aws ec2 modify-instance-metadata-options "
                    "--http-tokens required --http-endpoint enabled). 2) İcra "
                    "rolunun icazələrini minimuma endirin. 3) Yenilənmiş "
                    "describe-instances məlumatını yenidən analiz edin — tapıntı "
                    "yalnız HttpTokens=required təsdiqlənəndə yox olur. Qeyd: "
                    "IAM Deny siyasəti ilə IMDSv1-i söndürmək olmur."
                ),
                evidence={
                    "instance_id": instance.id,
                    "http_tokens": instance.http_tokens,
                },
                fix={},
                reaches_admin=False,
            )
        )
    return findings
