"""Rule: iam:PassRole + ec2:RunInstances with an EC2-trusted privileged role.

A principal that may pass a privileged role to a new EC2 instance and run that
instance can obtain the role's credentials through the instance metadata
service. The path only exists when the role's trust policy actually allows the
EC2 service principal (ec2.amazonaws.com): PassRole on a role that does not
trust EC2 cannot be used this way, so the trust check is mandatory.
"""
from __future__ import annotations

from fnmatch import fnmatchcase

from ..i18n import lang, pick
from ..parser import Account, Principal, Statement
from .base import guardrail_caveat, Finding, grant_sources, pretty_source

RULE_ID = "PASSROLE-EC2"
EC2_SERVICE = "ec2.amazonaws.com"

# Resource types AWS evaluates for a standard ec2:RunInstances launch.
# A scoped grant (e.g. instance/*, image/*, ...) is enough — the action does
# not need Resource "*". Requiring every type keeps the check conservative:
# a grant covering only some of them cannot actually launch an instance.
_LAUNCH_TYPES = (
    "instance",
    "image",
    "subnet",
    "security-group",
    "volume",
    "network-interface",
)


def _pattern_covers_type(pattern: str, kind: str, account: str) -> bool:
    """Does one IAM resource pattern cover `arn:aws:ec2:<any-region>:<account>:<kind>/*`?

    Region is ignored on purpose: a grant scoped to one region still allows
    launching there. Account must be "*" or the principal's own account.
    """
    if pattern == "*":
        return True
    parts = pattern.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn" or parts[1] != "aws" or parts[2] != "ec2":
        return False
    if parts[4] not in ("*", account):
        return False
    tail = parts[5].lower()
    return tail == "*" or fnmatchcase(f"{kind}/*", tail) or fnmatchcase(kind, tail)


def _covers_launch_type(st: Statement, kind: str, account: str) -> bool:
    if st.not_resources:
        # Same worst-case semantics as covers_resource("*"): an Allow counts,
        # a Deny does not (it leaves the listed exceptions open).
        return st.effect == "Allow"
    return any(_pattern_covers_type(p, kind, account) for p in st.resources)


def _type_allowed(p: Principal, kind: str) -> bool:
    """ec2:RunInstances on one resource type, honouring unconditional Denies."""
    allowed = False
    for st in p.statements:
        if not st.covers_action("ec2:RunInstances") or not _covers_launch_type(st, kind, p.account_id):
            continue
        if st.effect == "Deny" and not st.has_condition:
            return False
        if st.effect == "Allow":
            allowed = True
    return allowed


def can_run_instances(p: Principal) -> bool:
    """May `p` launch an EC2 instance? True for Resource "*" and for scoped
    grants covering every resource type a standard launch touches."""
    return all(_type_allowed(p, kind) for kind in _LAUNCH_TYPES)


def _launch_sources(p: Principal) -> list[str]:
    """Policies granting ec2:RunInstances on at least one launch resource type."""
    return sorted(
        {
            st.source
            for st in p.statements
            if st.effect == "Allow"
            and st.covers_action("ec2:RunInstances")
            and any(_covers_launch_type(st, kind, p.account_id) for kind in _LAUNCH_TYPES)
        }
    )


def run(account: Account, graph) -> list[Finding]:
    findings: list[Finding] = []
    principals = sorted((*account.users.values(), *account.roles.values()), key=lambda p: p.name)

    for p in principals:
        if p.is_admin:
            continue
        if not can_run_instances(p):
            continue
        admin_roles = [
            r
            for r in account.roles.values()
            if r.is_effective_admin
            and EC2_SERVICE in r.trusted
            and p.can("iam:PassRole", r.arn)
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
            | set(_launch_sources(p))
        )
        if lang() == "en":
            story = (
                f"'{p.name}' is not an administrator, but it can launch an EC2 instance, "
                f"pass an admin role ({role_names}) to it (iam:PassRole) and obtain the "
                f"role's temporary credentials through the instance profile "
                f"({', '.join(pretty_source(s) for s in sources)}). Only roles whose trust "
                f"policy allows the {EC2_SERVICE} service are considered — otherwise the "
                f"pass would not work. So if this account's credentials are stolen, the "
                f"attacker can fully take over the account via the instance."
            )
            recommendation = (
                f"Restrict iam:PassRole for '{p.name}' to only the required, non-admin "
                f"roles (do not allow passing {role_names}). Alternative: remove the "
                f"{EC2_SERVICE} principal from those roles' trust policies. Quick "
                f"guardrail: add an explicit Deny on iam:PassRole for those roles."
                f"{guardrail_caveat()}"
            )
            title = "Take an admin role's keys with iam:PassRole + ec2:RunInstances"
        else:
            story = (
                f"«{p.name}» administrator deyil, lakin EC2 instansı işə sala, ona admin "
                f"rolunu ({role_names}) ötürə (iam:PassRole) və instans profil vasitəsilə "
                f"rolun müvəqqəti açarlarını götürə bilər ({', '.join(pretty_source(s) for s in sources)}). "
                f"Yalnız o rollar nəzərə alınır ki, etibar siyasətləri "
                f"{EC2_SERVICE} servisinə etibar edir — başqa halda ötürmə işə yaramaz. "
                f"Deməli, bu hesabın girişi oğurlanarsa, hücumçu instans vasitəsilə hesabı "
                f"tam ələ keçirə bilər."
            )
            recommendation = (
                f"«{p.name}» üçün iam:PassRole icazəsini yalnız lazım olan, admin olmayan "
                f"rollara məhdudlaşdırın ({role_names} rollarını ötürməyə icazə verməyin). "
                f"Alternativ: həmin rolların trust siyasətindən {EC2_SERVICE} principal-ını "
                f"çıxarın. Sürətli qoruyucu: həmin rollar üçün iam:PassRole-a açıq Deny "
                f"əlavə edin."
                f"{guardrail_caveat()}"
            )
            title = "iam:PassRole + ec2:RunInstances ilə admin rolunun açarlarını götürmək"
        findings.append(
            Finding(
                rule_id=RULE_ID,
                title=title,
                severity="critical",
                attacker=p.name,
                path=[p.name, "iam:PassRole + ec2:RunInstances", *[r.name for r in admin_roles]],
                story=story,
                recommendation=recommendation,
                evidence={"role_arns": [r.arn for r in admin_roles], "granted_by": sources},
                fix={
                    "kind": p.kind,
                    "name": p.name,
                    "deny_actions": ["iam:PassRole"],
                    "resources": [r.arn for r in admin_roles],
                },
            )
        )
    return findings
