import { useState } from "react";
import { Link, Navigate } from "react-router-dom";
import { useApp } from "../state.jsx";
import Graph from "../components/Graph.jsx";
import PolicyDiff from "../components/PolicyDiff.jsx";
import { Btn, Icon, Policy, SEV } from "../components/ui.jsx";

function CopyBtn({ doc }) {
  const [done, setDone] = useState(false);
  const copy = () => {
    navigator.clipboard?.writeText(JSON.stringify(doc, null, 2)).catch(() => {});
    setDone(true);
    setTimeout(() => setDone(false), 1500);
  };
  return (
    <Btn className="!px-3 !py-1.5 !text-label-sm" onClick={copy}>
      <Icon name="content_copy" size={16} />{done ? "Kopyalandı" : "Kopyala"}
    </Btn>
  );
}

export default function Fixed() {
  const { fixed } = useApp();
  if (!fixed) return <Navigate to="/" replace />;
  const { before, after, score_before, score_after, paths_removed, guardrails } = fixed;
  const ok = after.summary.findings === 0;

  return (
    <main className="flex-1 max-w-7xl w-full mx-auto px-gutter-xl py-gutter-lg flex flex-col gap-gutter-xl">
      <section className={`${ok ? "bg-success-surface border-success" : "bg-warning-surface border-warning"} border rounded px-gutter-md py-gutter-md flex items-center gap-gutter-sm`}>
        <Icon name={ok ? "check_circle" : "warning"} size={20} className={ok ? "text-success-text" : "text-warning-text"} />
        <h1 className={`font-title text-title-md ${ok ? "text-on-success-surface" : "text-on-warning-surface"}`}>
          {ok
            ? `${paths_removed} hücum yolu bağlandı. Düzəlişdən sonra analiz yenidən işlədildi.`
            : `${paths_removed} yol bağlandı, ${after.summary.findings} tapıntı qalır.`}
        </h1>
      </section>

      <section aria-label="Əvvəl və sonra müqayisəsi" className="grid grid-cols-1 lg:grid-cols-[1fr_auto_1fr] gap-gutter-lg items-center">
        <article className="bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
          <header className="flex items-center justify-between gap-gutter-md">
            <span className="font-title text-title-md text-on-surface-panel">Əvvəl</span>
            <div className="flex items-center gap-gutter-xs">
              <span className="font-label text-label-sm text-text-secondary">Risk balı:</span>
              <span className={`font-display text-display-lg-mobile tabular-nums ${score_before ? "text-danger-text" : "text-success-text"}`}>{score_before}</span>
            </div>
          </header>
          <Graph graph={before.graph} height={260} compact />
        </article>

        <div className="flex justify-center">
          <div className="bg-surface-panel border border-border rounded px-gutter-md py-gutter-sm">
            <span className="font-headline text-headline-md text-on-surface tabular-nums">{score_before} → {score_after}</span>
          </div>
        </div>

        <article className={`bg-surface-panel border ${ok ? "border-success" : "border-border"} rounded p-gutter-lg flex flex-col gap-gutter-md`}>
          <header className="flex items-center justify-between gap-gutter-md">
            <span className="font-title text-title-md text-on-surface-panel">Sonra</span>
            <div className="flex items-center gap-gutter-xs">
              <span className="font-label text-label-sm text-text-secondary">Risk balı:</span>
              <span className={`font-display text-display-lg-mobile tabular-nums ${score_after ? "text-danger-text" : "text-success-text"}`}>{score_after}</span>
            </div>
          </header>
          <Graph graph={after.graph} height={260} compact />
        </article>
      </section>

      <section aria-label="Tətbiq olunan guardrail siyasətləri" className="flex flex-col gap-gutter-md">
        <h2 className="font-headline text-headline-md text-on-surface">Tətbiq olunan guardrail siyasətləri</h2>
        {guardrails.length === 0 && (
          <p className="font-body text-body-md text-text-secondary bg-surface-panel border border-border rounded px-gutter-md py-gutter-md">
            Heç bir avtomatik guardrail tətbiq olunmadı — qalan tapıntılar manual
            remediation tələb edir (əsas konfiqurasiya dəyişilməli və yenidən analiz edilməlidir).
          </p>
        )}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-gutter-lg items-stretch">
          {guardrails.map((g) => (
            <article key={`${g.kind}:${g.principal}`} className="h-full bg-surface-panel border border-border rounded p-gutter-md flex flex-col justify-between gap-gutter-md">
              <div className="flex flex-col gap-gutter-sm">
                <header className="flex items-center justify-between gap-gutter-sm">
                  <h3 className="font-mono text-mono-sm text-on-surface-panel">{g.principal}</h3>
                  <span className="font-mono text-mono-sm text-success-text">{g.policy_name}</span>
                </header>
                <Policy doc={g.policy} />
                <details className="border-t border-border pt-gutter-xs">
                  <summary className="cursor-pointer font-label text-label-sm text-on-surface-panel hover:text-accent-blue select-none py-gutter-xs">
                    Siyasət fərqi (əvvəl → sonra)
                  </summary>
                  <PolicyDiff diff={g.diff} />
                </details>
              </div>
              <footer><CopyBtn doc={g.policy} /></footer>
            </article>
          ))}
        </div>
      </section>

      {after.findings.length > 0 && (
        <section aria-label="Qalan tapıntılar" className="flex flex-col gap-gutter-md">
          <h2 className="font-headline text-headline-md text-on-surface">Qalan tapıntılar</h2>
          <p className="font-body text-body-md text-text-secondary">
            Bu tapıntılar üçün avtomatik guardrail yaradılmayıb — əsas konfiqurasiya
            dəyişilməli və yenidən analiz edilməlidir. Guardrail onları bağlamır.
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-gutter-md">
            {after.findings.map((f) => {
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
                  <h3 className="font-title text-title-md text-on-surface-panel">{f.title}</h3>
                  <p className="font-body text-body-md text-text-secondary">{f.story}</p>
                </article>
              );
            })}
          </div>
        </section>
      )}

      <section className="bg-surface-panel border border-border rounded px-gutter-md py-gutter-md flex flex-wrap items-center justify-between gap-gutter-md">
        <p className="font-body text-body-md text-text-secondary">
          Bu müvəqqəti qoruma addımıdır. Daimi həll: icazəni sil və ya dar resursa məhdudlaşdır.
        </p>
        <Link to="/" className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded bg-surface border border-border text-on-surface font-label text-label-lg hover:border-accent-blue hover:text-accent-blue transition-colors duration-state-change shrink-0">
          Başqa fayl analiz et
        </Link>
      </section>
    </main>
  );
}
