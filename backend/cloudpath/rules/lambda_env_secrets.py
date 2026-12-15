"""Rule: Lambda environment variables whose NAMES look like secrets.

lambda:GetFunctionConfiguration returns Environment.Variables, so anyone who
can read the function's configuration can read whatever was put there. This
rule flags variables whose names match a conservative secret pattern
(PASSWORD, TOKEN, SECRET, KEY, CREDENTIAL, ...).

Hard rules:
- Only variable NAMES are inspected and reported. Values are never read into
  the model, never stored, never put into findings, replay, logs or API
  output — the parser keeps names only.
- This is MANUAL remediation: deleting a value requires changing the Lambda
  configuration, which an IAM Deny policy cannot do. No guardrail is
  generated, verify() cannot close the finding, and the risk score stays
  truthful until a fresh analysis of the updated export comes back clean.
"""
from __future__ import annotations

import re

from ..i18n import pick
from ..parser import Account
from .base import Finding

RULE_ID = "LAMBDA-ENV-SECRETS"

# Conservative name tokens. A match means "potentially sensitive", not "is a
# secret" — the story says exactly that.
_SENSITIVE_TOKENS = (
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "TOKEN",
    "CREDENTIAL",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "SECRET_KEY",
    "SESSION_KEY",
    "AUTH",
)


def _looks_sensitive(name: str) -> bool:
    normalized = re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")
    return any(token in normalized for token in _SENSITIVE_TOKENS)


def run(account: Account, graph) -> list[Finding]:
    findings: list[Finding] = []

    for fn in account.functions:
        sensitive = [v for v in fn.env_vars if _looks_sensitive(v)]
        if not sensitive:
            continue
        names = "», «".join(sensitive)
        findings.append(
            Finding(
                rule_id=RULE_ID,
                title=pick(
                    "Lambda funksiyasının mühit dəyişənlərində potensial sirrlər",
                    "Potential secrets in Lambda environment variables",
                ),
                severity="high",
                attacker=fn.name,
                path=[fn.name, "mühit dəyişənləri", "potensial sirrlər"],
                story=pick(
                    f"«{fn.name}» funksiyasının mühit dəyişənləri arasında adından "
                    f"həssas görünən dəyişənlər var: «{names}». lambda:GetFunction* "
                    f"icazəsi olan hər principal bu dəyərləri oxuya bilər. "
                    f"Diqqət: alət yalnız dəyişənin ADINA baxır, dəyərə heç vaxt "
                    f"müraciət etmir və dəyəri göstərmir. AdLar adətən sirr "
                    f"saxlamaq üçün istifadə olunmur — real sirrlər AWS Secrets "
                    f"Manager və ya SSM Parameter Store-da saxlanmalıdır.",
                    f"The '{fn.name}' function has environment variables whose names "
                    f"look sensitive: «{names}». Any principal with lambda:GetFunction* "
                    f"permission can read those values. Note: the tool only looks at "
                    f"variable NAMES — it never reads or shows values. Names are not "
                    f"meant for secrets; real secrets belong in AWS Secrets Manager "
                    f"or SSM Parameter Store.",
                ),
                recommendation=pick(
                    "Manual remediation: 1) Həssas dəyərləri funksiya konfiqurasiyasından "
                    "silin və onları Secrets Manager / SSM Parameter Store-a köçürün, "
                    "funksiya icra roluna yalnız oxuma icazəsi verin. 2) Artıq sızmış "
                    "ola bilən dəyərləri ROTASIYA edin (yeni dəyər yaradın). "
                    "3) Yenilənmiş ixracı yenidən analiz edin — tapıntı yalnız "
                    "dəyişən silindikdən sonra yox olur. Qeyd: ümumi IAM Deny "
                    "siyasəti ilə bu problem həll olunmur.",
                    "Manual remediation: 1) Remove the sensitive values from the function "
                    "configuration and move them to Secrets Manager / SSM Parameter "
                    "Store; grant the execution role read-only access. 2) ROTATE values "
                    "that may already have leaked (issue new ones). 3) Re-analyse the "
                    "updated export — the finding only clears once the variables are "
                    "removed. Note: a generic IAM Deny policy cannot fix this.",
                ),
                evidence={
                    "function_arn": fn.arn,
                    "function_name": fn.name,
                    "variables": sensitive,
                    "detection": "name-based heuristic; values never read",
                },
                fix={},
                reaches_admin=False,
            )
        )
    return findings
