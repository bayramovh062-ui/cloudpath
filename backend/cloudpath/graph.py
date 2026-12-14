"""Build a directed graph of who can reach what in an Account.

Nodes are IAM users, IAM roles and Lambda functions. Edges:
  - principal --can_update_code--> lambda function   (lambda:UpdateFunctionCode or
                                                       lambda:UpdateFunctionConfiguration)
  - lambda function --runs_as--> IAM role            (the function's execution role)
  - principal --can_assume--> IAM role               (sts:AssumeRole: the role's trust policy
                                                       names the caller AND the caller's own
                                                       policies do not block it, see
                                                       Account.can_assume)
"""
from __future__ import annotations

import networkx as nx

from .parser import Account

UPDATE_CODE = "lambda:UpdateFunctionCode"
UPDATE_CONFIG = "lambda:UpdateFunctionConfiguration"  # can attach a malicious layer / change env
INVOKE = "lambda:InvokeFunction"


def _short(arn: str) -> str:
    return arn.rsplit("/", 1)[-1].rsplit(":", 1)[-1]


def build_graph(account: Account) -> nx.DiGraph:
    graph = nx.DiGraph()
    principals = [*account.users.values(), *account.roles.values()]

    for p in principals:
        graph.add_node(p.arn, kind=p.kind, name=p.name, admin=p.is_admin)

    for fn in account.functions:
        graph.add_node(fn.arn, kind="lambda", name=fn.name, admin=False)
        if fn.role_arn:
            if fn.role_arn not in graph:
                graph.add_node(fn.role_arn, kind="role", name=_short(fn.role_arn), admin=False)
            graph.add_edge(fn.arn, fn.role_arn, type="runs_as")
        for p in principals:
            actions = [a for a in (UPDATE_CODE, UPDATE_CONFIG) if p.can(a, fn.arn)]
            if actions:
                graph.add_edge(p.arn, fn.arn, type="can_update_code", actions=actions)

    for bucket in account.buckets:
        graph.add_node(bucket.arn, kind="bucket", name=bucket.name, admin=False)
    for instance in account.instances:
        graph.add_node(instance.id, kind="ec2", name=instance.id, admin=False)

    for role in account.roles.values():
        for p in principals:
            mode = account.can_assume(p, role)
            if mode:
                graph.add_edge(p.arn, role.arn, type="can_assume", trust=mode)

    return graph
