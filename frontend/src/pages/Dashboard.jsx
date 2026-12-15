import { useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { useApp } from "../state.jsx";
import { usePrefs } from "../i18n.jsx";
import { downloadReport } from "../api.js";
import Graph from "../components/Graph.jsx";
import { Btn, ErrorBox, Icon, Policy, Stat, sevInfo } from "../components/ui.jsx";

const LEGEND = [
  ["bg-[#3B82F6]", "legend.user"], ["bg-[#A855F7]", "legend.role"], ["bg-[#F97316]", "legend.lambda"],
  ["bg-[#64748B]", "legend.permission"], ["bg-danger border-2 border-[#EAB308]", "legend.admin"],
];

const SEV_RANK = { critical: 0, high: 1, medium: 2 };

export default function Dashboard() {
  const { result, fix } = useApp();
  const { t } = usePrefs();
  const nav = useNavigate();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [account, setAccount] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [exporting, setExporting] = useState("");
  if (!result) return <Navigate to="/" replace />;

  const { summary: s, findings } = result;
  const clean = s.findings === 0;

  const accounts = [...new Set(findings.map((f) => f.attacker).filter(Boolean))].sort();
  const severities = [...new Set(findings.map((f) => f.severity))].sort(
    (a, b) => (SEV_RANK[a] ?? 9) - (SEV_RANK[b] ?? 9)
  );
  const filtered = findings.filter(
    (f) =>
      (account === "all" || f.attacker === account) &&
      (severity === "all" || f.severity === severity)
  );
  const filtersActive = account !== "all" || severity !== "all";

  // Group displayed findings by attacker (account), sorted by severity then id.
  const groups = [];
  for (const f of [...filtered].sort(
    (a, b) =>
      (a.attacker || "").localeCompare(b.attacker || "") ||
      (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) ||
      a.id.localeCompare(b.id)
  )) {
    const last = groups[groups.length - 1];
    if (last && last.attacker === (f.attacker || "")) last.items.push(f);
    else groups.push({ attacker: f.attacker || t("unknown"), items: [f] });
  }

  async function remediate() {
    setBusy(true);
    try {
      await fix();
      nav("/duzelis");
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  async function exportReport(format) {
    setExporting(format);
    setError("");
    try {
      // Filters are reflected in the export; the scope is stated inside the file.
      await downloadReport(
        result,
        filtersActive ? filtered.map((f) => f.id) : null,
        format
      );
    } catch (e) {
      setError(e.message);
    } finally {
      setExporting("");
    }
  }

  const selectCls =
    "bg-surface border border-border rounded px-2 py-1.5 font-label text-label-sm text-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-blue";

  return (
    <main className="flex-1 max-w-7xl w-full mx-auto px-gutter-xl py-gutter-lg grid grid-cols-1 lg:grid-cols-[3fr_2fr] gap-gutter-lg items-start">
      <section aria-label={t("dash.summaryAria")} className="flex flex-col gap-gutter-lg">
        <div className="bg-surface-panel border border-border rounded p-gutter-md flex flex-wrap items-center justify-between gap-gutter-md">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-gutter-md flex-1">
            <Stat big label={t("riskScore")} value={s.risk_score} tone={clean ? "text-success-text" : "text-danger-text"} />
            <Stat label={t("dash.findings")} value={s.findings} />
            <Stat label={t("dash.user")} value={s.users} />
            <Stat label={t("dash.role")} value={s.roles} />
          </div>
          {!clean && (
            <Btn variant="success" disabled={busy} onClick={remediate} className="shrink-0">
              <Icon name="verified_user" />{t("fixAndVerify")}
            </Btn>
          )}
          {s.risk_score_note && (
            <p className="basis-full font-label text-label-sm text-text-secondary">{s.risk_score_note}</p>
          )}
        </div>

        <ErrorBox>{error}</ErrorBox>

        <div className="bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
          <div className="flex items-center justify-between gap-gutter-md">
            <h1 className="font-title text-title-md text-on-surface-panel">{t("dash.graphTitle")}</h1>
            <span className={`font-label text-label-sm ${clean ? "text-success-text" : "text-danger-text"}`}>
              {clean ? t("dash.noPath") : t("dash.pathFound")}
            </span>
          </div>
          <Graph graph={result.graph} />
          <div className="flex flex-wrap items-center gap-x-gutter-lg gap-y-gutter-sm pt-gutter-xs border-t border-border">
            {LEGEND.map(([dot, key]) => (
              <div key={key} className="flex items-center gap-gutter-xs">
                <span className={`w-3 h-3 rounded-full inline-block ${dot}`} />
                <span className="font-label text-label-sm text-text-secondary">{t(key)}</span>
              </div>
            ))}
            <div className="flex items-center gap-gutter-xs"><span className="w-4 h-0.5 bg-border-hover inline-block" /><span className="font-label text-label-sm text-text-secondary">{t("legend.normal")}</span></div>
            <div className="flex items-center gap-gutter-xs"><span className="w-4 h-1 bg-danger inline-block" /><span className="font-label text-label-sm text-text-secondary">{t("legend.attack")}</span></div>
          </div>
        </div>
      </section>

      <aside aria-label={t("dash.findingsAria")} className="flex flex-col gap-gutter-md lg:max-h-[760px] lg:overflow-y-auto lg:pr-gutter-xs">
        {findings.length > 0 && (
          <div className="bg-surface-panel border border-border rounded p-gutter-md flex flex-col gap-gutter-sm">
            <div className="flex flex-wrap items-center gap-gutter-sm">
              <label className="flex items-center gap-gutter-xs font-label text-label-sm text-text-secondary">
                {t("account")}
                <select className={selectCls} value={account} onChange={(e) => setAccount(e.target.value)}>
                  <option value="all">{t("all")}</option>
                  {accounts.map((a) => (
                    <option key={a} value={a}>{a}</option>
                  ))}
                </select>
              </label>
              <label className="flex items-center gap-gutter-xs font-label text-label-sm text-text-secondary">
                {t("severity")}
                <select className={selectCls} value={severity} onChange={(e) => setSeverity(e.target.value)}>
                  <option value="all">{t("all")}</option>
                  {severities.map((sv) => (
                    <option key={sv} value={sv}>{sevInfo(sv, t).label}</option>
                  ))}
                </select>
              </label>
              {filtersActive && (
                <Btn className="!px-3 !py-1.5 !text-label-sm" onClick={() => { setAccount("all"); setSeverity("all"); }}>
                  <Icon name="filter_alt_off" size={16} />{t("dash.clearFilters")}
                </Btn>
              )}
            </div>
            <div className="flex flex-wrap items-center justify-between gap-gutter-sm border-t border-border pt-gutter-sm">
              <span className="font-label text-label-sm text-text-secondary">
                {filtered.length === findings.length
                  ? t("dash.findingsCount", { n: findings.length })
                  : t("dash.findingsShown", { shown: filtered.length, total: findings.length })}
              </span>
              <span className="flex items-center gap-gutter-xs">
                <Btn className="!px-3 !py-1.5 !text-label-sm" disabled={!!exporting} onClick={() => exportReport("json")}>
                  <Icon name="download" size={16} />{exporting === "json" ? t("dash.creating") : "JSON"}
                </Btn>
                <Btn className="!px-3 !py-1.5 !text-label-sm" disabled={!!exporting} onClick={() => exportReport("md")}>
                  <Icon name="download" size={16} />{exporting === "md" ? t("dash.creating") : "Markdown"}
                </Btn>
              </span>
            </div>
            <p className="font-label text-label-sm text-text-secondary">
              {filtersActive ? t("dash.exportNoteFiltered") : t("dash.exportNoteAll")}
            </p>
          </div>
        )}
        {clean && (
          <div className="bg-success-surface border border-success rounded p-gutter-md text-body-md text-on-success-surface">
            {t("dash.clean")}
          </div>
        )}
        {!clean && findings.length > 0 && filtered.length === 0 && (
          <div className="bg-surface-panel border border-border rounded p-gutter-md text-body-md text-text-secondary">
            {t("dash.emptyFilter")}
          </div>
        )}
        {groups.map((g) => (
          <div key={g.attacker} className="flex flex-col gap-gutter-md">
            {groups.length > 1 && (
              <h2 className="font-label text-label-sm text-text-secondary uppercase tracking-wide pt-gutter-xs">
                {t("dash.accountGroup")} <span className="font-mono text-mono-sm text-on-surface-panel">{g.attacker}</span>
              </h2>
            )}
            {g.items.map((f) => {
              const sev = sevInfo(f.severity, t);
              return (
                <article key={f.id} className={`bg-surface-panel border border-border border-l-4 ${sev.border} rounded p-gutter-md flex flex-col gap-gutter-sm`}>
                  <header className="flex items-center justify-between gap-gutter-sm">
                    <span className={`inline-flex px-2 py-0.5 rounded-sm font-label text-label-sm ${sev.badge}`}>{sev.label}</span>
                    <span className="flex items-center gap-gutter-xs">
                      {f.manual_remediation && (
                        <span className="inline-flex px-2 py-0.5 rounded-sm font-label text-label-sm bg-warning-surface text-on-warning-surface">{t("manualRemediation")}</span>
                      )}
                      <code className="font-mono text-mono-sm text-text-secondary">{f.rule_id}</code>
                    </span>
                  </header>
                  <h2 className="font-title text-title-md text-on-surface-panel">{f.title}</h2>
                  <p className="font-body text-body-md text-text-secondary">{f.story}</p>
                  <p className="font-body text-body-md text-on-surface-panel">
                    <span className="font-label text-label-lg text-success-text">{t("dash.fix")} </span>{f.recommendation}
                  </p>
                  <div className="pt-gutter-xs">
                    <Btn className="!px-3 !py-1.5 !text-label-sm" onClick={() => nav(`/replay/${f.id}`)}>
                      <Icon name="play_arrow" size={16} />{t("dash.replay")}
                    </Btn>
                  </div>
                  {f.policy ? (
                    <details className="pt-gutter-xs border-t border-border">
                      <summary className="cursor-pointer font-label text-label-sm text-on-surface-panel hover:text-accent-blue select-none py-gutter-xs">
                        {t("dash.policy")}
                      </summary>
                      <Policy doc={f.policy} />
                    </details>
                  ) : (
                    <p className="pt-gutter-xs border-t border-border font-label text-label-sm text-text-secondary">
                      {t("dash.manualNote")}
                    </p>
                  )}
                </article>
              );
            })}
          </div>
        ))}
      </aside>
    </main>
  );
}
