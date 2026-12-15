"""Rule: publicly accessible S3 buckets.

Reads the export's `Buckets` list. A bucket is reported only when the export
actually carries evidence of public access:

- `PublicAccessBlockConfiguration` with any of the four public-access block
  flags set to false, or
- a bucket `Policy` that Allows a public principal ("*" / {"AWS": "*"})
  an s3 read action.

A bucket whose export entry has neither field is NOT reported: missing data
is not proof of exposure. This is MANUAL remediation — closing a public
bucket means changing the bucket configuration, which an IAM Deny policy
cannot do, so no guardrail is generated and verify() cannot close the
finding.
"""
from __future__ import annotations

import fnmatch

from ..i18n import pick
from ..parser import Account, _as_list
from .base import Finding

RULE_ID = "S3-PUBLIC-BUCKET"

_PAB_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)
_READ_ACTIONS = ("s3:GetObject", "s3:ListBucket", "s3:Get*")


def _public_principal(principal) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for value in principal.values():
            if value == "*" or (isinstance(value, list) and "*" in value):
                return True
    return False


def _policy_is_public(policy: dict) -> bool:
    for st in _as_list(policy.get("Statement")):
        if st.get("Effect") != "Allow":
            continue
        if not _public_principal(st.get("Principal")):
            continue
        actions = _as_list(st.get("Action"))
        for action in actions:
            for wanted in _READ_ACTIONS:
                if fnmatch.fnmatchcase(action.lower(), wanted.lower()):
                    return True
    return False


def run(account: Account, graph) -> list[Finding]:
    findings: list[Finding] = []

    for bucket in account.buckets:
        reasons: list[str] = []
        pab = bucket.public_access_block
        if isinstance(pab, dict):
            disabled = [f for f in _PAB_FLAGS if pab.get(f) is False]
            if disabled:
                reasons.append(
                    pick(
                        "Public Access Block qismən deaktivdir: " + ", ".join(disabled),
                        "Public Access Block is partially disabled: " + ", ".join(disabled),
                    )
                )
        if bucket.policy is not None and _policy_is_public(bucket.policy):
            reasons.append(
                pick(
                    "bucket siyasəti ictimai principal-a (\"*\") oxuma icazəsi verir",
                    "bucket policy grants read access to a public principal (\"*\")",
                )
            )
        if not reasons:
            continue

        findings.append(
            Finding(
                rule_id=RULE_ID,
                title=pick(
                    "İctimai giriş mümkün olan S3 bucket",
                    "Publicly accessible S3 bucket",
                ),
                severity="high",
                attacker=bucket.name,
                path=[bucket.name, "ictimai giriş", "məlumat sızması riski"],
                story=pick(
                    f"«{bucket.name}» bucket-ində ictimai giriş üçün sübut var: "
                    f"{'; '.join(reasons)}. İctimai bucket-dəki bütün obyektlər "
                    f"anonim daxil ola bilən hər kəs üçün oxuna bilər. Diqqət: alət "
                    f"bucket-in(metadata) konfiqurasiyasına baxır, obyektlərin "
                    f"içindəki məlumatları göstərmir.",
                    f"Evidence of public access exists on the '{bucket.name}' bucket: "
                    f"{'; '.join(reasons)}. Every object in a public bucket can be read "
                    f"by anyone who can reach it anonymously. Note: the tool inspects "
                    f"the bucket (metadata) configuration, not the objects inside it.",
                ),
                recommendation=pick(
                    "Manual remediation: 1) Public Access Block-un dörd bayrağını da "
                    "true edin (s3api put-public-access-block). 2) Bucket siyasətindən "
                    "ictimai principal-a icazələri silin. 3) Bucket-in Exposure "
                    f"üçün hazırkı əlçatanlıq niyyətini yoxlayın. 4) Yenilənmiş "
                    "məlumatı yenidən analiz edin — tapıntı yalnız konfiqurasiya "
                    "dəyişildikdən sonra yox olur. Qeyd: IAM Deny siyasəti ilə "
                    "bucket-in ictimai girişini bağlamaq olmur.",
                    "Manual remediation: 1) Enable all four Public Access Block flags "
                    "(s3api put-public-access-block). 2) Remove public-principal "
                    "permissions from the bucket policy. 3) Review whether the bucket's "
                    "current exposure is intentional. 4) Re-analyse the updated data — "
                    "the finding only clears once the configuration changes. Note: an "
                    "IAM Deny policy cannot close a public bucket.",
                ),
                evidence={
                    "bucket": bucket.name,
                    "bucket_arn": bucket.arn,
                    "reasons": reasons,
                },
                fix={},
                reaches_admin=False,
            )
        )
    return findings
