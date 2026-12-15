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

from .i18n import pick

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2}


def _limitations() -> list[str]:
    return [
        pick(
            "Alət tam offline və yalnız oxuma rejimindədir; AWS hesabına heç vaxt qoşulmur.",
            "The tool is fully offline and read-only; it never connects to an AWS account.",
        ),
        pick(
            "Permission boundary, AWS Organizations SCP, resurs əsaslı siyasətlər, "
            "Condition-lar və cross-account modellər dəqiq qiymətləndirilmir.",
            "Permission boundaries, AWS Organizations SCPs, resource-based policies, "
            "conditions and cross-account models are not evaluated precisely.",
        ),
        pick(
            "Risk balı yalnız alətin qaydalarının görə biləcəyi yolları sayır; 0 bal "
            "təhlükəsizlik demək deyil.",
            "The risk score only counts paths visible to the tool's rules; a score of 0 "
            "does not mean the account is safe.",
        ),
        pick(
            "Manual remediation tapıntıları (məs. LAMBDA-ENV-SECRETS, S3-PUBLIC-BUCKET, "
            "EC2-IMDSV1) avtomatik Deny ilə bağlanmır — əsas konfiqurasiya dəyişilməli "
            "və yenidən analiz edilməlidir.",
            "Manual-remediation findings (e.g. LAMBDA-ENV-SECRETS, S3-PUBLIC-BUCKET, "
            "EC2-IMDSV1) cannot be closed by an automatic Deny — the underlying "
            "configuration must be changed and re-analysed.",
        ),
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
        "limitations": _limitations(),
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

    scope_text = pick(
        "bütün tapıntılar",
        "all findings",
    ) if scope["kind"] == "all" else pick(
        f"filtrlənmiş tapıntılar ({scope['reported_findings']}/{scope['total_findings']})",
        f"filtered findings ({scope['reported_findings']}/{scope['total_findings']})",
    )
    out = [
        pick("# CloudPath — Təhlil Hesabatı", "# CloudPath — Analysis Report"),
        "",
        pick(f"- **Yaradılıb:** {report['generated_at']}", f"- **Generated:** {report['generated_at']}"),
        pick(f"- **Əhatə:** {scope_text}", f"- **Scope:** {scope_text}"),
        pick(f"- **Risk balı:** {summary['risk_score']} (qayda sayı: {summary['rules_checked']})",
             f"- **Risk score:** {summary['risk_score']} (rules checked: {summary['rules_checked']})"),
        "",
        pick("## Xülasə", "## Summary"),
        "",
        pick("| Göstərici | Dəyər |", "| Metric | Value |"),
        pick("|---|---|", "|---|---|"),
        pick(f"| Hesabat olunan tapıntı | {summary['findings']} |",
             f"| Reported findings | {summary['findings']} |"),
        pick(f"| Risk balı | {summary['risk_score']} |", f"| Risk score | {summary['risk_score']} |"),
        pick(f"| Yoxlanılan qayda | {summary['rules_checked']} |",
             f"| Rules checked | {summary['rules_checked']} |"),
        pick(f"| İstifadəçi / rol / Lambda | {report['account']['users']} / {report['account']['roles']} / {report['account']['lambda_functions']} |",
             f"| Users / roles / Lambda | {report['account']['users']} / {report['account']['roles']} / {report['account']['lambda_functions']} |"),
        "",
        pick("### Severity üzrə", "### By severity"),
        "",
        pick("| Severity | Say |", "| Severity | Count |"),
        pick("|---|---|", "|---|---|"),
    ]
    for sev in ("critical", "high", "medium"):
        out.append(f"| {_md(sev)} | {summary['by_severity'].get(sev, 0)} |")

    findings = sorted(
        report["findings"],
        key=lambda f: (f.get("attacker") or "", _SEVERITY_RANK.get(f.get("severity"), 9), f.get("id") or ""),
    )
    if findings:
        out += ["", pick("## Tapıntılar", "## Findings"), ""]
        current_attacker = None
        for f in findings:
            attacker = f.get("attacker") or pick("(naməlum)", "(unknown)")
            if attacker != current_attacker:
                current_attacker = attacker
                out += [pick(f"### Principal: {_md(attacker)}", f"### Principal: {_md(attacker)}"), ""]
            sev = f.get("severity") or "medium"
            remediation = (
                pick("**Manual remediation** — avtomatik Deny ilə bağlanmır",
                     "**Manual remediation** — cannot be closed by an automatic Deny")
                if f["remediation"] == "manual"
                else pick("Avtomatik guardrail mövcuddur", "Automatic guardrail available")
            )
            out += [
                f"#### [{f['id']}] {_md(f['title'])}",
                "",
                pick(f"- **Qayda:** `{f['rule_id']}` · **Severity:** {_md(sev)}",
                     f"- **Rule:** `{f['rule_id']}` · **Severity:** {_md(sev)}"),
                pick(f"- **Remediation:** {remediation}", f"- **Remediation:** {remediation}"),
                pick(f"- **İzah:** {_md(f['description'])}", f"- **Description:** {_md(f['description'])}"),
                pick(f"- **Tövsiyə:** {_md(f['recommendation'])}", f"- **Recommendation:** {_md(f['recommendation'])}"),
            ]
            if f.get("replay"):
                steps = " → ".join(_md(s["text"]) for s in f["replay"])
                out.append(pick(f"- **Hücum addımları:** {steps}", f"- **Attack steps:** {steps}"))
            ev_lines = _evidence_lines(f.get("evidence"))
            if ev_lines:
                out.append(pick("- **Sübut:**", "- **Evidence:**"))
                out += ev_lines
            out.append("")
    else:
        out += ["", pick("## Tapıntılar", "## Findings"), "",
                pick("Tapıntı yoxdur.", "No findings."), ""]

    if report["warnings"]:
        out += [pick("## Xəbərdarlıqlar", "## Warnings"), ""]
        out += [f"- {_md(w)}" for w in report["warnings"]]
        out.append("")

    out += [pick("## Məhdudiyyətlər", "## Limitations"), ""]
    out += [f"- {lim}" for lim in report["limitations"]]
    out.append("")
    return "\n".join(out)
