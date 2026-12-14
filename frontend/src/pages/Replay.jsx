import { useEffect, useMemo, useState } from "react";
import { Navigate, useNavigate, useParams } from "react-router-dom";
import { useApp } from "../state.jsx";
import Graph from "../components/Graph.jsx";
import { Btn, ErrorBox, Icon, Policy, SEV } from "../components/ui.jsx";

const STEP_LABEL = {
  can_update_code: "Kod yenilənməsi", runs_as: "Rol icrası", is_admin: "Admin ələ keçirmə",
  has_permission: "İcazənin istifadəsi", passes_role: "Rolun ötürülməsi", escalates: "Yüksəlmə",
  can_assume: "Rolun götürülməsi", disables_monitoring: "Monitorinqin pozulması",
  has_secret_env: "Həssas mühit dəyişəni", public_access: "İctimai giriş", imdsv1_enabled: "IMDSv1 aktivdir",
};

/** Lay the finding's own path out left to right: x by depth, y by order within a depth. */
function pathGraph(result, replay) {
  const known = Object.fromEntries(result.graph.nodes.map((n) => [n.id, n]));
  const depth = { [replay[0].source]: 0 };
  replay.forEach((s) => { depth[s.target] = Math.max(depth[s.target] ?? 0, (depth[s.source] ?? 0) + 1); });
  const rows = {};
  const nodes = Object.keys(depth).map((id) => {
    const d = depth[id];
    rows[d] = (rows[d] ?? -1) + 1;
    return { ...known[id], position: { x: d * 190, y: rows[d] * 110 } };
  });
  const edges = replay.map((s) => ({ source: s.source, target: s.target, attack: true }));
  return { nodes, edges };
}

export default function Replay() {
  const { fid } = useParams();
  const { result, fix } = useApp();
  const nav = useNavigate();
  const [step, setStep] = useState(0);
  const [playing, setPlaying] = useState(true);
  const [speed, setSpeed] = useState(1);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const finding = result?.findings.find((f) => f.id === fid);
  const replay = finding?.replay;
  const graph = useMemo(
    () => (finding && replay?.length ? pathGraph(result, replay) : null),
    [finding, result, replay]
  );
  const last = replay ? replay.length - 1 : 0;

  useEffect(() => {
    if (!playing || !replay || step >= last) return;
    const t = setTimeout(() => setStep((s) => s + 1), 1200 / speed);
    return () => clearTimeout(t);
  }, [playing, step, speed, last, replay]);

  if (!finding || !replay?.length) return <Navigate to={result ? "/analiz" : "/"} replace />;
  const sev = SEV[finding.severity] || SEV.medium;

  async function remediate() {
    setBusy(true);
    try { await fix(); nav("/duzelis"); } catch (e) { setError(e.message); setBusy(false); }
  }

  const restart = () => { setStep(0); setPlaying(true); };
  const toggle = () => (step >= last ? restart() : setPlaying((p) => !p));

  return (
    <main className="flex-1 max-w-7xl w-full mx-auto px-gutter-xl py-gutter-lg grid grid-cols-1 lg:grid-cols-[1fr_360px] gap-gutter-lg items-start">
      <section className="flex flex-col gap-gutter-lg">
        <div className="bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
          <div className="flex flex-wrap items-center justify-between gap-gutter-md">
            <div className="flex items-center gap-gutter-sm">
              <h1 className="font-title text-title-md text-on-surface-panel">Hücum Yolunun Addım-Addım Təkrarı</h1>
              <code className="font-mono text-mono-sm text-text-secondary bg-surface border border-border rounded-sm px-2 py-0.5">{finding.rule_id}</code>
            </div>
            <span className="inline-flex px-2.5 py-1 rounded-sm bg-warning-surface text-on-warning-surface font-label text-label-sm">
              Aktiv addım: {step + 1} / {replay.length}
            </span>
          </div>
          <Graph graph={graph} replay={replay} step={step} preset height={300} />
        </div>

        <div className="bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
          <div className="grid gap-gutter-md" style={{ gridTemplateColumns: `repeat(${replay.length}, minmax(0, 1fr))` }}>
            {replay.map((s, i) => (
              <div key={i} className="flex items-center gap-gutter-sm">
                <span className={`w-6 h-6 rounded-full font-label text-label-sm flex items-center justify-center shrink-0 tabular-nums ${i <= step ? "bg-warning text-on-warning" : "bg-surface border border-border text-text-secondary"}`}>{i + 1}</span>
                <span className={`font-label text-label-sm ${i === step ? "text-warning-text" : i < step ? "text-on-surface-panel" : "text-text-secondary"}`}>{STEP_LABEL[s.type] || s.type}</span>
              </div>
            ))}
          </div>

          <div className="w-full h-2 bg-surface border border-border rounded-full overflow-hidden" role="progressbar" aria-valuenow={step + 1} aria-valuemin={1} aria-valuemax={replay.length}>
            <div className="h-full bg-warning transition-all duration-300" style={{ width: `${((step + 1) / replay.length) * 100}%` }} />
          </div>

          <div className="bg-warning-surface border border-warning rounded px-gutter-md py-gutter-sm flex items-center gap-gutter-sm">
            <Icon name="bolt" className="text-warning-text shrink-0" />
            <p className="font-body text-body-md text-on-warning-surface">Addım {step + 1}/{replay.length}: {replay[step].text}</p>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-gutter-md pt-gutter-xs">
            <div className="flex flex-wrap items-center gap-gutter-sm">
              <Btn onClick={restart}><Icon name="replay" />Əvvələ qayıt</Btn>
              <Btn variant="primary" onClick={toggle}>
                <Icon name={playing && step < last ? "pause" : "play_arrow"} />{playing && step < last ? "Dayandır" : "Davam et"}
              </Btn>
              <Btn onClick={() => { setPlaying(false); setStep(step < last ? step + 1 : 0); }}>
                Növbəti addım<Icon name="skip_next" />
              </Btn>
            </div>
            <div className="flex items-center gap-gutter-xs bg-surface border border-border rounded p-gutter-xs" role="group" aria-label="Təkrar sürəti">
              {[1, 2].map((v) => (
                <button key={v} type="button" onClick={() => setSpeed(v)}
                  className={`px-2.5 py-1 rounded-sm font-label text-label-sm tabular-nums transition-colors duration-state-change ${speed === v ? "bg-primary text-on-primary" : "text-text-secondary hover:text-on-surface"}`}>{v}x</button>
              ))}
            </div>
          </div>
        </div>
      </section>

      <aside className="bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
        <header className="flex items-center justify-between gap-gutter-sm">
          <span className={`inline-flex px-2 py-0.5 rounded-sm font-label text-label-sm ${sev.badge}`}>{sev.label}</span>
          <code className="font-mono text-mono-sm text-text-secondary">{finding.rule_id}</code>
        </header>
        <h2 className="font-title text-title-md text-on-surface-panel">{finding.title}</h2>
        <p className="font-body text-body-md text-text-secondary">{finding.story}</p>
        {finding.manual_remediation ? (
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-label text-label-sm text-on-surface-panel">Manual remediation</span>
            <p className="font-body text-body-md text-text-secondary">
              Bu tapıntı avtomatik Deny siyasəti ilə bağlanmır — əsas konfiqurasiya
              dəyişilməli və yenidən analiz edilməlidir. Düzəlişdən sonra bu tapıntı
              yalnız konfiqurasiya həqiqətən dəyişəndə yox olur.
            </p>
          </div>
        ) : (
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-label text-label-sm text-on-surface-panel">Bu yolu bağlayan guardrail siyasəti</span>
            <Policy doc={finding.policy} />
          </div>
        )}
        <ErrorBox>{error}</ErrorBox>
        {!finding.manual_remediation && (
          <Btn variant="success" className="w-full" disabled={busy} onClick={remediate}>
            <Icon name="verified_user" />Düzəlt və yenidən yoxla
          </Btn>
        )}
      </aside>
    </main>
  );
}
