"""Parse an AWS IAM export into a small in-memory model.

Input is the JSON from `aws iam get-account-authorization-details`, optionally
with a `LambdaFunctions` list (the `Functions` array of `aws lambda list-functions`).
Everything here is read-only and works offline: no AWS credentials are used.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _match(patterns, value):
    value = value.lower()
    return any(fnmatchcase(value, p.lower()) for p in patterns)


ASSUME_ROLE = "sts:AssumeRole"

# ARN tails that mean "every resource of this type" (e.g. arn:aws:iam::123456789012:user/*).
_BROAD_TAILS = {"*", "user/*", "role/*", "group/*", "policy/*", "function:*"}

# IAM actions that on their own let a principal make itself administrator.
_IAM_ESCALATION_KEYS = (
    "iam:PutUserPolicy",
    "iam:AttachUserPolicy",
    "iam:CreatePolicyVersion",
)


def _is_broad_resource(pattern: str) -> bool:
    """True for "*" and for ARN patterns that cover every resource of one type.

    Used when a rule asks "is this allowed on any resource?": a grant on
    arn:aws:iam::*:user/* is as dangerous as "*" for user-targeted actions.
    """
    if pattern == "*":
        return True
    parts = pattern.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn":
        return False
    account, tail = parts[4], parts[5]
    return (account == "*" or account.isdigit()) and tail in _BROAD_TAILS


@dataclass
class Statement:
    effect: str
    actions: list[str]
    resources: list[str]
    not_actions: list[str] = field(default_factory=list)
    not_resources: list[str] = field(default_factory=list)
    has_condition: bool = False
    source: str = ""

    def covers_action(self, action: str) -> bool:
        if self.not_actions:
            return not _match(self.not_actions, action)
        return _match(self.actions, action)

    def covers_resource(self, resource: str | None) -> bool:
        if resource is None:
            return True
        if self.not_resources:
            # NotResource = every resource except the listed ones. For the question
            # "is this allowed on ANY resource?" an Allow counts (worst case for the
            # defender) but a Deny does not, because it leaves the listed ones open.
            if resource == "*":
                return self.effect == "Allow"
            return not _match(self.not_resources, resource)
        if resource == "*":  # "any resource": also accept type-wide ARN patterns
            return any(_is_broad_resource(p) for p in self.resources)
        return _match(self.resources, resource)

    @property
    def is_admin(self) -> bool:
        return (
            self.effect == "Allow"
            and not self.has_condition
            and "*" in self.actions
            and "*" in self.resources
        )

    @property
    def is_effective_admin(self) -> bool:
        """Full admin, or full IAM control (iam:*), or NotAction that leaves IAM open.

        Anyone with full IAM control can make themselves administrator, so as a
        *target* (e.g. a Lambda execution role) this is as bad as AdministratorAccess.
        A plain single permission such as iam:PutUserPolicy does not count here.

        It must reach every IAM object of a type: "*", a type-wide ARN such as
        arn:aws:iam::*:user/*, or NotResource (everything except some resources).
        """
        if self.effect != "Allow" or self.has_condition:
            return False
        if not (self.not_resources or any(_is_broad_resource(r) for r in self.resources)):
            return False
        if self.not_actions:
            # NotAction is dangerous when it leaves at least one classic IAM
            # escalation action open (NotAction: ["iam:*"] leaves none).
            return any(not _match(self.not_actions, a) for a in _IAM_ESCALATION_KEYS)
        return any(a.lower() in ("*", "iam:*") for a in self.actions)


@dataclass
class Principal:
    kind: str  # "user" or "role"
    name: str
    arn: str
    statements: list[Statement] = field(default_factory=list)
    trusted: list[str] = field(default_factory=list)  # roles only

    def can(self, action: str, resource: str | None = None) -> bool:
        """Does this principal's policy allow `action` (on `resource`, if given)?

        Conservative for a security tool: an Allow with a Condition still counts
        (worst case for the defender); a Deny with a Condition is ignored.
        """
        allowed = False
        for st in self.statements:
            if not (st.covers_action(action) and st.covers_resource(resource)):
                continue
            if st.effect == "Deny" and not st.has_condition:
                return False
            if st.effect == "Allow":
                allowed = True
        return allowed

    def denied(self, action: str, resource: str | None = None) -> bool:
        """Is there an unconditional explicit Deny for `action` (on `resource`)?

        Needed where an Allow is not required (a role that trusts the caller by ARN),
        but an explicit Deny in the caller's own policies still blocks the action.
        """
        return any(
            st.effect == "Deny"
            and not st.has_condition
            and st.covers_action(action)
            and st.covers_resource(resource)
            for st in self.statements
        )

    @property
    def account_id(self) -> str:
        parts = self.arn.split(":")
        return parts[4] if len(parts) > 4 else ""

    @property
    def is_admin(self) -> bool:
        return any(s.is_admin for s in self.statements)

    @property
    def is_effective_admin(self) -> bool:
        return any(s.is_effective_admin for s in self.statements)


@dataclass
class LambdaFunction:
    name: str
    arn: str
    role_arn: str
    # Environment variable NAMES only. Values are secrets: they are never read,
    # stored or serialized (rules/lambda_env_secrets.py classifies the names).
    env_vars: list[str] = field(default_factory=list)


@dataclass
class Bucket:
    """S3 bucket evidence from the export's `Buckets` list.

    `public_access_block` is the PublicAccessBlockConfiguration object when the
    export carries it, `policy` the bucket policy document when present. Both
    stay None when the export does not include them — rules must stay silent
    rather than guess.
    """

    name: str
    arn: str
    public_access_block: dict | None = None
    policy: dict | None = None


@dataclass
class Instance:
    """EC2 instance evidence from `describe-instances` (`Reservations`).

    `http_tokens` is MetadataOptions.HttpTokens ("optional" | "required");
    None means the export did not say, and rules must stay silent.
    """

    id: str
    http_tokens: str | None = None


@dataclass
class Account:
    users: dict[str, Principal] = field(default_factory=dict)
    roles: dict[str, Principal] = field(default_factory=dict)
    functions: list[LambdaFunction] = field(default_factory=list)
    buckets: list[Bucket] = field(default_factory=list)
    instances: list[Instance] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def principal_by_arn(self, arn: str) -> Principal | None:
        for p in (*self.users.values(), *self.roles.values()):
            if p.arn == arn:
                return p
        return None

    def trust_mode(self, caller: Principal, role: Principal) -> str | None:
        """How does `role`'s trust policy name `caller`? None = it does not.

        "direct": the trust policy lists the caller's exact ARN. In the same account
                  that alone is enough to assume the role (no Allow needed).
        "account": it trusts the caller's whole account (root). The caller also needs
                  an Allow for sts:AssumeRole in its own policies.
        "wildcard": Principal "*". Same as "account": an Allow is needed.
        A Condition on the trust statement is ignored (worst case for the defender).
        Cross-account callers are not modelled: only the caller's own account counts.
        """
        if caller.account_id != role.account_id:
            return None
        acct = caller.account_id
        mode = None
        for t in role.trusted:
            if t == caller.arn:
                return "direct"
            if t == "*":
                mode = mode or "wildcard"
            elif t == acct or t == f"arn:aws:iam::{acct}:root":
                mode = mode or "account"
        return mode

    def can_assume(self, caller: Principal, role: Principal) -> str | None:
        """Return the trust mode if `caller` can assume `role`, else None.

        Both sides must agree: the role's trust policy must name the caller and the
        caller's own policies must not deny sts:AssumeRole on the role. For "account"
        and "wildcard" trust the caller also needs an explicit Allow.
        """
        if caller.arn == role.arn:
            return None
        mode = self.trust_mode(caller, role)
        if mode is None:
            return None
        if mode == "direct":
            return None if caller.denied(ASSUME_ROLE, role.arn) else mode
        return mode if caller.can(ASSUME_ROLE, role.arn) else None


def parse_document(doc, source: str) -> list[Statement]:
    statements = []
    for st in _as_list((doc or {}).get("Statement")):
        statements.append(
            Statement(
                effect=st.get("Effect", "Allow"),
                actions=_as_list(st.get("Action")),
                resources=_as_list(st.get("Resource")),
                not_actions=_as_list(st.get("NotAction")),
                not_resources=_as_list(st.get("NotResource")),
                has_condition=bool(st.get("Condition")),
                source=source,
            )
        )
    return statements


def _trusted_principals(doc) -> list[str]:
    trusted: list[str] = []
    for st in _as_list((doc or {}).get("Statement")):
        if st.get("Effect", "Allow") != "Allow":
            continue
        principal = st.get("Principal")
        if principal == "*":
            trusted.append("*")
        elif isinstance(principal, dict):
            for value in principal.values():
                trusted.extend(_as_list(value))
    return trusted


def build_account(data: dict) -> Account:
    account = Account()

    managed: dict[str, dict] = {}
    for policy in data.get("Policies", []):
        default = next(
            (v for v in policy.get("PolicyVersionList", []) if v.get("IsDefaultVersion")),
            None,
        )
        if default:
            managed[policy["Arn"]] = default.get("Document")

    def attached(items, label):
        out: list[Statement] = []
        for item in items or []:
            arn = item["PolicyArn"]
            if arn in managed:
                out += parse_document(managed[arn], f"managed:{item.get('PolicyName', arn)}")
            else:
                account.warnings.append(f"{label}: managed policy not in export: {arn}")
        return out

    def inline(items):
        out: list[Statement] = []
        for item in items or []:
            out += parse_document(item.get("PolicyDocument"), f"inline:{item.get('PolicyName')}")
        return out

    groups: dict[str, list[Statement]] = {}
    for group in data.get("GroupDetailList", []):
        name = group["GroupName"]
        groups[name] = inline(group.get("GroupPolicyList")) + attached(
            group.get("AttachedManagedPolicies"), f"group {name}"
        )

    for user in data.get("UserDetailList", []):
        name = user["UserName"]
        statements = inline(user.get("UserPolicyList")) + attached(
            user.get("AttachedManagedPolicies"), f"user {name}"
        )
        for group_name in user.get("GroupList", []):
            if group_name in groups:
                statements += groups[group_name]
            else:
                account.warnings.append(f"user {name}: group not in export: {group_name}")
        account.users[name] = Principal("user", name, user["Arn"], statements)

    for role in data.get("RoleDetailList", []):
        name = role["RoleName"]
        statements = inline(role.get("RolePolicyList")) + attached(
            role.get("AttachedManagedPolicies"), f"role {name}"
        )
        account.roles[name] = Principal(
            "role",
            name,
            role["Arn"],
            statements,
            _trusted_principals(role.get("AssumeRolePolicyDocument")),
        )

    for fn in data.get("LambdaFunctions", data.get("Functions", [])):
        variables = ((fn.get("Environment") or {}).get("Variables")) or {}
        account.functions.append(
            LambdaFunction(
                fn["FunctionName"],
                fn["FunctionArn"],
                fn.get("Role", ""),
                sorted(variables.keys()),
            )
        )

    for bucket in data.get("Buckets", []) or []:
        name = bucket.get("Name")
        if not name:
            continue
        policy = bucket.get("Policy")
        if isinstance(policy, str):
            try:
                policy = json.loads(policy)
            except ValueError:
                policy = None
        account.buckets.append(
            Bucket(
                name=name,
                arn=bucket.get("Arn") or f"arn:aws:s3:::{name}",
                public_access_block=bucket.get("PublicAccessBlockConfiguration"),
                policy=policy if isinstance(policy, dict) else None,
            )
        )

    for reservation in data.get("Reservations", []) or []:
        for instance in reservation.get("Instances", []) or []:
            instance_id = instance.get("InstanceId")
            if not instance_id:
                continue
            metadata = instance.get("MetadataOptions") or {}
            account.instances.append(
                Instance(id=instance_id, http_tokens=metadata.get("HttpTokens"))
            )

    return account


def load_account(path: str | Path) -> Account:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return build_account(data)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m cloudpath.parser <iam-export.json>")
        return 2
    account = load_account(argv[1])
    print(
        f"Users: {len(account.users)}  Roles: {len(account.roles)}  "
        f"Lambda functions: {len(account.functions)}"
    )
    for principal in (*account.users.values(), *account.roles.values()):
        flag = "  <- ADMIN" if principal.is_admin else ""
        print(f"  [{principal.kind}] {principal.name}: {len(principal.statements)} statements{flag}")
    for fn in account.functions:
        role = account.principal_by_arn(fn.role_arn)
        role_name = role.name if role else fn.role_arn
        flag = "  <- ADMIN ROLE" if role and role.is_admin else ""
        print(f"  [lambda] {fn.name} runs as {role_name}{flag}")
    for warning in account.warnings:
        print("WARNING:", warning)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
