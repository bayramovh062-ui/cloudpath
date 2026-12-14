"""Data-driven rules for well-known IAM privilege-escalation permissions.

Each spec says: a non-admin principal that is allowed ALL of `actions` on any
resource ("*") can turn itself into an administrator. `needs` adds a condition on
the rest of the account, so a rule only fires when the path is actually usable
(e.g. CreateAccessKey is only dangerous if there is another admin user).

Paths follow public research (e.g. Bishop Fox "IAM Vulnerable", Rhino Security Labs,
the pathfinding.cloud catalogue). Rules are written independently for this project.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..parser import Account, Principal
from .base import GUARDRAIL_CAVEAT, Finding, grant_sources, pretty_source


@dataclass(frozen=True)
class Spec:
    rule_id: str
    title: str
    severity: str
    actions: tuple[str, ...]  # all must be allowed on "*"
    fix_actions: tuple[str, ...]  # what the guardrail denies
    mechanism: str  # one plain-language sentence (Azerbaijani)
    needs: str | None = None  # "admin_user" | "admin_role" | "any_role"


SPECS: list[Spec] = [
    Spec(
        "IAM-PUT-USER-POLICY",
        "iam:PutUserPolicy ilə özünə admin siyasəti yazmaq",
        "critical",
        ("iam:PutUserPolicy",),
        ("iam:PutUserPolicy",),
        "iam:PutUserPolicy ilə istənilən istifadəçiyə, o cümlədən özünə, inline siyasət yazmaq "
        "olar; hücumçu özünə hər şeyə icazə verən siyasət yazıb administrator ola bilər.",
    ),
    Spec(
        "IAM-ATTACH-USER-POLICY",
        "iam:AttachUserPolicy ilə özünə AdministratorAccess qoşmaq",
        "critical",
        ("iam:AttachUserPolicy",),
        ("iam:AttachUserPolicy",),
        "iam:AttachUserPolicy ilə istənilən istifadəçiyə hazır AdministratorAccess siyasətini "
        "qoşmaq olar.",
    ),
    Spec(
        "IAM-ATTACH-ROLE-POLICY",
        "iam:AttachRolePolicy + sts:AssumeRole ilə admin rolu götürmək",
        "critical",
        ("iam:AttachRolePolicy", "sts:AssumeRole"),
        ("iam:AttachRolePolicy",),
        "iam:AttachRolePolicy ilə bir rola AdministratorAccess qoşub, sonra sts:AssumeRole ilə "
        "həmin rolu götürmək olar.",
        needs="any_role",
    ),
    Spec(
        "IAM-CREATE-POLICY-VERSION",
        "iam:CreatePolicyVersion ilə siyasəti admin siyasətinə çevirmək",
        "critical",
        ("iam:CreatePolicyVersion",),
        ("iam:CreatePolicyVersion",),
        "iam:CreatePolicyVersion ilə mövcud siyasətin yeni versiyasını hər şeyə icazə verən "
        "edib standart versiya etmək olar; həmin siyasət qoşulduğu hər hesabı admin edir.",
    ),
    Spec(
        "IAM-CREATE-ACCESS-KEY",
        "iam:CreateAccessKey ilə admin istifadəçinin adından daxil olmaq",
        "high",
        ("iam:CreateAccessKey",),
        ("iam:CreateAccessKey",),
        "iam:CreateAccessKey ilə başqa istifadəçi (məsələn admin) üçün yeni açar yaradıb onun "
        "adından daxil olmaq olar.",
        needs="admin_user",
    ),
    Spec(
        "IAM-UPDATE-LOGIN-PROFILE",
        "iam:UpdateLoginProfile ilə admin istifadəçinin parolunu dəyişmək",
        "high",
        ("iam:UpdateLoginProfile",),
        ("iam:UpdateLoginProfile",),
        "iam:UpdateLoginProfile ilə başqa istifadəçinin konsol parolunu dəyişib onun yerinə "
        "daxil olmaq olar.",
        needs="admin_user",
    ),
    Spec(
        "IAM-UPDATE-ASSUME-ROLE-POLICY",
        "iam:UpdateAssumeRolePolicy ilə admin rola özünü əlavə etmək",
        "critical",
        ("iam:UpdateAssumeRolePolicy", "sts:AssumeRole"),
        ("iam:UpdateAssumeRolePolicy",),
        "iam:UpdateAssumeRolePolicy ilə admin rolunun etibar siyasətini dəyişib özünü ora "
        "əlavə etmək, sonra sts:AssumeRole ilə rolu götürmək olar.",
        needs="admin_role",
    ),
]


def _needs_ok(spec: Spec, principal: Principal, account: Account) -> bool:
    if spec.needs == "admin_user":
        return any(u.is_effective_admin and u.name != principal.name for u in account.users.values())
    if spec.needs == "admin_role":
        return any(r.is_effective_admin for r in account.roles.values())
    if spec.needs == "any_role":
        return bool(account.roles)
    return True


def run(account: Account, graph) -> list[Finding]:
    findings: list[Finding] = []
    principals = sorted((*account.users.values(), *account.roles.values()), key=lambda p: p.name)

    for p in principals:
        if p.is_admin:
            continue
        for spec in SPECS:
            if not all(p.can(a, "*") for a in spec.actions):
                continue
            if not _needs_ok(spec, p, account):
                continue

            sources = sorted({s for a in spec.actions for s in grant_sources(p, a, "*")})
            story = (
                f"«{p.name}» administrator deyil, lakin {', '.join(spec.actions)} icazələrinə "
                f"hər hansı resurs üzərində sahibdir ({', '.join(pretty_source(s) for s in sources)}). "
                f"{spec.mechanism} Deməli, bu hesabın girişi oğurlanarsa, hücumçu hesabı tam "
                f"ələ keçirə bilər."
            )
            recommendation = (
                f"«{p.name}» üçün {', '.join(spec.fix_actions)} icazəsini götürün və ya yalnız "
                f"zəruri resursa (Resource) və şərtə (Condition) məhdudlaşdırın. Sürətli "
                f"qoruyucu: bu hesaba həmin əməliyyat üçün açıq Deny siyasəti əlavə edin "
                f"(CloudPath düzəliş siyasətini özü yaradır)."
                f"{GUARDRAIL_CAVEAT}"
            )
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    title=spec.title,
                    severity=spec.severity,
                    attacker=p.name,
                    path=[p.name, ", ".join(spec.fix_actions), "Administrator"],
                    story=story,
                    recommendation=recommendation,
                    evidence={"actions": list(spec.actions), "granted_by": sources},
                    fix={
                        "kind": p.kind,
                        "name": p.name,
                        "deny_actions": list(spec.fix_actions),
                        "resources": ["*"],
                    },
                )
            )
    return findings
