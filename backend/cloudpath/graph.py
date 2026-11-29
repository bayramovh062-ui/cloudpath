"""Build a directed graph of who can reach what in an Account.

Nodes are IAM users, IAM roles and Lambda functions. Edges:
  - principal --can_update_code--> lambda function   (lambda:UpdateFunctionCode)
  - lambda function --runs_as--> IAM role            (the function's execution role)
"""
from __future__ import annotations

import networkx as nx

from .parser import Account

UPDATE_CODE = "lambda:UpdateFunctionCode"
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
            if p.can(UPDATE_CODE, fn.arn):
                graph.add_edge(p.arn, fn.arn, type="can_update_code")

    return graph
