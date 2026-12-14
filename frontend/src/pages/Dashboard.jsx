import { useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { useApp } from "../state.jsx";
import Graph from "../components/Graph.jsx";
import { Btn, ErrorBox, Icon, Policy, SEV, Stat } from "../components/ui.jsx";

const LEGEND = [
  ["bg-[#3B82F6]", "İstifadəçi"], ["bg-[#A855F7]", "IAM rolu"], ["bg-[#F97316]", "Lambda funksiyası"],
  ["bg-[#64748B]", "İcazə"], ["bg-danger border-2 border-[#EAB308]", "Administrator"],
];

export default function Dashboard() {
  const { result, fix } = useApp();
  const nav = useNavigate();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (!result) return <Navigate to="/" replace />;

  const { summary: s, findings } = result;
  const clean = s.findings === 0;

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

  return (
    <main className="flex-1 max-w-7xl w-full mx-auto px-gutter-xl py-gutter-lg grid grid-cols-1 lg:grid-cols-[3fr_2fr] gap-gutter-lg items-start">
      <section aria-label="Xülasə və hücum yolu qrafiki" className="flex flex-col gap-gutter-lg">
        <div className="bg-surface-panel border border-border rounded p-gutter-md flex flex-wrap items-center justify-between gap-gutter-md">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-gutter-md flex-1">
            <Stat big label="Risk balı" value={s.risk_score} tone={clean ? "text-success-text" : "text-danger-text"} />
            <Stat label="Tapıntı" value={s.findings} />
            <Stat label="İstifadəçi" value={s.users} />
            <Stat label="Rol" value={s.roles} />
          </div>
          {!clean && (
            <Btn variant="success" disabled={busy} onClick={remediate} className="shrink-0">
              <Icon name="verified_user" />Düzəlt və yenidən yoxla
            </Btn>
          )}
          {s.risk_score_note && (
            <p className="basis-full font-label text-label-sm text-text-secondary">{s.risk_score_note}</p>
          )}
        </div>

        <ErrorBox>{error}</ErrorBox>

        <div className="bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
          <div className="flex items-center justify-between gap-gutter-md">
            <h1 className="font-title text-title-md text-on-surface-panel">İcazə və Hücum Yolu Qrafiki</h1>
            <span className={`font-label text-label-sm ${clean ? "text-success-text" : "text-danger-text"}`}>
              {clean ? "Bilinən hücum yolu tapılmadı" : "Aktiv yüksəlmə yolu aşkarlandı"}
            </span>
          </div>
          <Graph graph={result.graph} />
          <div className="flex flex-wrap items-center gap-x-gutter-lg gap-y-gutter-sm pt-gutter-xs border-t border-border">
            {LEGEND.map(([dot, label]) => (
              <div key={label} className="flex items-center gap-gutter-xs">
                <span className={`w-3 h-3 rounded-full inline-block ${dot}`} />
                <span className="font-label text-label-sm text-text-secondary">{label}</span>
              </div>
            ))}
            <div className="flex items-center gap-gutter-xs"><span className="w-4 h-0.5 bg-border-hover inline-block" /><span className="font-label text-label-sm text-text-secondary">Normal əlaqə</span></div>
            <div className="flex items-center gap-gutter-xs"><span className="w-4 h-1 bg-danger inline-block" /><span className="font-label text-label-sm text-text-secondary">Hücum yolu</span></div>
          </div>
        </div>
      </section>

      <aside aria-label="Tapıntılar siyahısı" className="flex flex-col gap-gutter-md lg:max-h-[760px] lg:overflow-y-auto lg:pr-gutter-xs">
        {clean && (
          <div className="bg-success-surface border border-success rounded p-gutter-md text-body-md text-on-success-surface">
            Bu hesabda bilinən yüksəlmə yolu tapılmadı.
          </div>
        )}
        {findings.map((f) => {
          const sev = SEV[f.severity] || SEV.medium;
          return (
            <article key={f.id} className={`bg-surface-panel border border-border border-l-4 ${sev.border} rounded p-gutter-md flex flex-col gap-gutter-sm`}>
              <header className="flex items-center justify-between gap-gutter-sm">
                <span className={`inline-flex px-2 py-0.5 rounded-sm font-label text-label-sm ${sev.badge}`}>{sev.label}</span>
                <span className="flex items-center gap-gutter-xs">
                  {f.manual_remediation && (
                    <span className="inline-flex px-2 py-0.5 rounded-sm font-label text-label-sm bg-warning-surface text-on-warning-surface">Manual remediation</span>
                  )}
                  <code className="font-mono text-mono-sm text-text-secondary">{f.rule_id}</code>
                </span>
              </header>
              <h2 className="font-title text-title-md text-on-surface-panel">{f.title}</h2>
              <p className="font-body text-body-md text-text-secondary">{f.story}</p>
              <p className="font-body text-body-md text-on-surface-panel">
                <span className="font-label text-label-lg text-success-text">Düzəliş: </span>{f.recommendation}
              </p>
              <div className="pt-gutter-xs">
                <Btn className="!px-3 !py-1.5 !text-label-sm" onClick={() => nav(`/replay/${f.id}`)}>
                  <Icon name="play_arrow" size={16} />Hücumu təkrar göstər
                </Btn>
              </div>
              {f.policy ? (
                <details className="pt-gutter-xs border-t border-border">
                  <summary className="cursor-pointer font-label text-label-sm text-on-surface-panel hover:text-accent-blue select-none py-gutter-xs">
                    Guardrail siyasəti
                  </summary>
                  <Policy doc={f.policy} />
                </details>
              ) : (
                <p className="pt-gutter-xs border-t border-border font-label text-label-sm text-text-secondary">
                  Manual remediation: avtomatik Deny ilə bağlanmır, konfiqurasiya dəyişilməlidir.
                </p>
              )}
            </article>
          );
        })}
      </aside>
    </main>
  );
}
