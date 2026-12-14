"""Build JSON and Markdown reports from an analysis result.

The report is derived ONLY from the /analyze viewmodel output, so it contains
exactly what the UI shows — no fabricated fields. `finding_ids` optionally
restricts the report to a subset (the UI's active filters); the scope is
always stated explicitly in the report itself.

Secret safety: finding evidence never contains environment-variable values
(the parser keeps names only), and this module never reads the raw export.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2}

_LIMITATIONS = [
    "Alət tam offline və yalnız oxuma rejimindədir; AWS hesabına heç vaxt qoşulmur.",
    "Permission boundary, AWS Organizations SCP, resurs əsaslı siyasətlər, "
    "Condition-lar və cross-account modellər dəqiq qiymətləndirilmir.",
    "Risk balı yalnız alətin qaydalarının görə biləcəyi yolları sayır; 0 bal "
    "təhlükəsizlik demək deyil.",
    "Manual remediation tapıntıları (məs. LAMBDA-ENV-SECRETS, S3-PUBLIC-BUCKET, "
    "EC2-IMDSV1) avtomatik Deny ilə bağlanmır — əsas konfiqurasiya dəyişilməli "
    "və yenidən analiz edilməlidir.",
]


def _select(result: dict, finding_ids: list[str] | None) -> tuple[list[dict], str]:
    findings = result.get("findings", [])
    if finding_ids is None:
        return list(findings), "all"
    wanted = set(finding_ids)
    return [f for f in findings if f.get("id") in wanted], "filtered"


def _finding_entry(f: dict) -> dict:
    return {
        "id": f.get("id"),
        "rule_id": f.get("rule_id"),
        "title": f.get("title"),
        "severity": f.get("severity"),
        "attacker": f.get("attacker"),
        "description": f.get("story"),
        "recommendation": f.get("recommendation"),
        "remediation": "manual" if f.get("manual_remediation") else "automatic",
        "evidence": f.get("evidence", {}),
        "replay": [
            {"type": s.get("type"), "text": s.get("text")}
            for s in f.get("replay", [])
        ],
        "policy": f.get("policy"),
    }


def build_json_report(
    result: dict, finding_ids: list[str] | None = None, generated_at: str | None = None
) -> dict:
    findings, scope = _select(result, finding_ids)
    summary = result.get("summary", {})
    return {
        "tool": "CloudPath",
        "version": "0.2.0",
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
        "scope": {
            "kind": scope,
            "finding_ids": finding_ids if scope == "filtered" else None,
            "total_findings": len(result.get("findings", [])),
            "reported_findings": len(findings),
        },
        "account": {
            "users": summary.get("users"),
            "roles": summary.get("roles"),
            "lambda_functions": summary.get("lambda_functions"),
        },
        "summary": {
            "risk_score": summary.get("risk_score"),
            "findings": len(findings),
            "by_severity": summary.get("by_severity", {}),
            "rules_checked": summary.get("rules_checked"),
            "risk_score_note": summary.get("risk_score_note"),
        },
        "findings": [_finding_entry(f) for f in findings],
        "graph": result.get("graph"),
        "warnings": result.get("warnings", []),
        "limitations": list(_LIMITATIONS),
    }


def _md(text) -> str:
    """Make user-controlled text safe inside a Markdown table cell."""
    return str(text).replace("|", "\\|").replace("\n", " ")


def _evidence_lines(evidence: dict) -> list[str]:
    lines = []
    for key, value in (evidence or {}).items():
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(v) for v in value)
        elif isinstance(value, dict):
            value = json.dumps(value, ensure_ascii=False)
        text = str(value)
        if len(text) > 300:
            text = text[:300] + "…"
        lines.append(f"  - `{key}`: {_md(text)}")
    return lines


def build_markdown_report(
    result: dict, finding_ids: list[str] | None = None, generated_at: str | None = None
) -> str:
    report = build_json_report(result, finding_ids, generated_at)
    scope = report["scope"]
    summary = report["summary"]

    scope_text = (
        "bütün tapıntılar"
        if scope["kind"] == "all"
        else f"filtrlənmiş tapıntılar ({scope['reported_findings']}/{scope['total_findings']})"
    )
    out = [
        "# CloudPath — Təhlil Hesabatı",
        "",
        f"- **Yaradılıb:** {report['generated_at']}",
        f"- **Əhatə:** {scope_text}",
        f"- **Risk balı:** {summary['risk_score']} (qayda sayı: {summary['rules_checked']})",
        "",
        "## Xülasə",
        "",
        "| Göstərici | Dəyər |",
        "|---|---|",
        f"| Hesabat olunan tapıntı | {summary['findings']} |",
        f"| Risk balı | {summary['risk_score']} |",
        f"| Yoxlanılan qayda | {summary['rules_checked']} |",
        f"| İstifadəçi / rol / Lambda | {report['account']['users']} / {report['account']['roles']} / {report['account']['lambda_functions']} |",
        "",
        "### Severity üzrə",
        "",
        "| Severity | Say |",
        "|---|---|",
    ]
    for sev in ("critical", "high", "medium"):
        out.append(f"| {_md(sev)} | {summary['by_severity'].get(sev, 0)} |")

    findings = sorted(
        report["findings"],
        key=lambda f: (f.get("attacker") or "", _SEVERITY_RANK.get(f.get("severity"), 9), f.get("id") or ""),
    )
    if findings:
        out += ["", "## Tapıntılar", ""]
        current_attacker = None
        for f in findings:
            attacker = f.get("attacker") or "(naməlum)"
            if attacker != current_attacker:
                current_attacker = attacker
                out += [f"### Principal: {_md(attacker)}", ""]
            sev = f.get("severity") or "medium"
            remediation = "**Manual remediation** — avtomatik Deny ilə bağlanmır" if f["remediation"] == "manual" else "Avtomatik guardrail mövcuddur"
            out += [
                f"#### [{f['id']}] {_md(f['title'])}",
                "",
                f"- **Qayda:** `{f['rule_id']}` · **Severity:** {_md(sev)}",
                f"- **Remediation:** {remediation}",
                f"- **İzah:** {_md(f['description'])}",
                f"- **Tövsiyə:** {_md(f['recommendation'])}",
            ]
            if f.get("replay"):
                steps = " → ".join(_md(s["text"]) for s in f["replay"])
                out.append(f"- **Hücum addımları:** {steps}")
            ev_lines = _evidence_lines(f.get("evidence"))
            if ev_lines:
                out.append("- **Sübut:**")
                out += ev_lines
            out.append("")
    else:
        out += ["", "## Tapıntılar", "", "Tapıntı yoxdur.", ""]

    if report["warnings"]:
        out += ["## Xəbərdarlıqlar", ""]
        out += [f"- {_md(w)}" for w in report["warnings"]]
        out.append("")

    out += ["## Məhdudiyyətlər", ""]
    out += [f"- {lim}" for lim in report["limitations"]]
    out.append("")
    return "\n".join(out)
