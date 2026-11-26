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


@dataclass
class Statement:
    effect: str
    actions: list[str]
    resources: list[str]
    not_actions: list[str] = field(default_factory=list)
    has_condition: bool = False
    source: str = ""

    def covers_action(self, action: str) -> bool:
        if self.not_actions:
            return not _match(self.not_actions, action)
        return _match(self.actions, action)

    def covers_resource(self, resource: str | None) -> bool:
        if resource is None:
            return True
        return _match(self.resources, resource)

    @property
    def is_admin(self) -> bool:
        return (
            self.effect == "Allow"
            and not self.has_condition
            and "*" in self.actions
            and "*" in self.resources
        )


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

    @property
    def is_admin(self) -> bool:
        return any(s.is_admin for s in self.statements)


@dataclass
class LambdaFunction:
    name: str
    arn: str
    role_arn: str


@dataclass
class Account:
    users: dict[str, Principal] = field(default_factory=dict)
    roles: dict[str, Principal] = field(default_factory=dict)
    functions: list[LambdaFunction] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def principal_by_arn(self, arn: str) -> Principal | None:
        for p in (*self.users.values(), *self.roles.values()):
            if p.arn == arn:
                return p
        return None


def parse_document(doc, source: str) -> list[Statement]:
    statements = []
    for st in _as_list((doc or {}).get("Statement")):
        statements.append(
            Statement(
                effect=st.get("Effect", "Allow"),
                actions=_as_list(st.get("Action")),
                resources=_as_list(st.get("Resource")),
                not_actions=_as_list(st.get("NotAction")),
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
        account.functions.append(
            LambdaFunction(fn["FunctionName"], fn["FunctionArn"], fn.get("Role", ""))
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
