import { useState } from "react";
import { call, callBinary } from "../api.js";
import { usePrefs } from "../i18n.jsx";
import { Btn, ErrorBox, Icon } from "../components/ui.jsx";

/**
 * Backend contract (implemented in backend/qrguard, served by backend/api.py):
 *   POST /qr/check  {"url": "..."}  ->
 *   { verdict: "danger"|"suspicious"|"safe", score: 0-100, url_defanged: str,
 *     checks: [{label: str, status: "bad"|"warn"|"ok"}],
 *     explanation: str, chain: [{url: str, status: "ok"|"warn"|"bad"}] }
 * POST /qr/decode (raw image bytes as body) reads the QR code and returns the same shape.
 */
const VERDICT_CLS = {
  danger: { icon: "gpp_bad", box: "bg-danger-surface border-danger", text: "text-on-danger-surface", tone: "text-danger-text", bar: "bg-danger" },
  suspicious: { icon: "gpp_maybe", box: "bg-warning-surface border-warning", text: "text-on-warning-surface", tone: "text-warning-text", bar: "bg-warning" },
  safe: { icon: "verified_user", box: "bg-success-surface border-success", text: "text-on-success-surface", tone: "text-success-text", bar: "bg-success" },
};
const CHECK = {
  bad: ["warning", "text-danger-text"], warn: ["alt_route", "text-warning-text"], ok: ["check_circle", "text-success-text"], skip: ["help", "text-text-secondary"],
};
const CHAIN_BOX = { ok: "border-border", warn: "border-warning", bad: "border-danger bg-danger-surface" };

export default function QrGuard() {
  const { t } = usePrefs();
  const [tab, setTab] = useState("link");
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function check() {
    setError(""); setResult(null); setBusy(true);
    try {
      setResult(await call("/qr/check", { url: url.trim() }));
    } catch (e) {
      setError(e.status === 404 || e.status === 405
        ? t("qr.oldBackend")
        : e.message);
    }
    setBusy(false);
  }

  async function checkImage(file) {
    setError(""); setResult(null); setBusy(true);
    try {
      setResult(await callBinary("/qr/decode", file));
    } catch (e) {
      setError(e.message);
    }
    setBusy(false);
  }

  const verdictKey = result && (result.verdict in VERDICT_CLS ? result.verdict : "suspicious");
  const v = result && { ...VERDICT_CLS[verdictKey], title: t(`qr.${verdictKey}`) };

  return (
    <main className="flex-1 max-w-4xl w-full mx-auto px-gutter-xl py-gutter-xl flex flex-col gap-gutter-xl">
      <section className="bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
        <div className="flex flex-wrap items-center justify-between gap-gutter-md">
          <div role="tablist" aria-label={t("qr.tabAria")} className="inline-flex items-center bg-surface border border-border rounded p-gutter-xs gap-gutter-xs">
            {[["qr", t("qr.tabImage")], ["link", t("qr.tabLink")]].map(([id, label]) => (
              <button key={id} role="tab" aria-selected={tab === id} type="button" onClick={() => setTab(id)}
                className={`px-3.5 py-1.5 rounded-sm font-label text-label-lg transition-colors duration-state-change ${tab === id ? "bg-primary text-on-primary" : "text-text-secondary hover:text-on-surface"}`}>{label}</button>
            ))}
          </div>
          <div className="flex items-center gap-gutter-xs text-text-secondary">
            <Icon name="lock" size={16} />
            <span className="font-label text-label-sm">{t("qr.offlineNote")}</span>
          </div>
        </div>
        <p className="font-label text-label-sm text-text-secondary">
          {t("qr.datasetNote")}
        </p>

        {tab === "qr" ? (
          <div className="bg-surface border-2 border-dashed border-border rounded p-gutter-xl flex flex-col items-center text-center gap-gutter-sm">
            <Icon name="qr_code_scanner" size={28} className="text-text-secondary" />
            <p className="font-title text-title-md text-on-surface">{busy ? t("qr.reading") : t("qr.pickImage")}</p>
            <p className="font-body text-body-md text-text-secondary">{t("qr.imageHint")}</p>
            <input type="file" accept="image/png,image/jpeg,image/webp" disabled={busy} aria-label={t("qr.imageAria")}
              onChange={(e) => e.target.files[0] && checkImage(e.target.files[0])}
              className="font-body text-body-md text-text-secondary" />
          </div>
        ) : (
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-gutter-sm">
            <label htmlFor="qr-url" className="sr-only">{t("qr.urlLabel")}</label>
            <input id="qr-url" type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://..."
              onKeyDown={(e) => e.key === "Enter" && url.trim() && check()}
              className="flex-1 bg-surface border border-border rounded px-gutter-md py-2.5 font-mono text-mono-sm text-on-surface focus:border-accent-blue focus:outline-none focus-visible:ring-2 focus-visible:ring-accent-blue" />
            <Btn variant="primary" className="!px-5 shrink-0" disabled={busy || !url.trim()} onClick={check}>
              {busy ? t("qr.checking") : t("qr.check")}
            </Btn>
          </div>
        )}
      </section>

      <ErrorBox>{error}</ErrorBox>

      {result && (
        <section aria-label={t("qr.resultAria")} className="flex flex-col gap-gutter-lg">
          <article className={`${v.box} border rounded p-gutter-lg flex flex-col gap-gutter-md`}>
            <div className="flex flex-wrap items-center justify-between gap-gutter-md">
              <div className="flex items-center gap-gutter-sm">
                <Icon name={v.icon} size={24} className={`${v.tone} shrink-0`} />
                <h1 className={`font-headline text-headline-md ${v.text}`}>{v.title}</h1>
              </div>
              <div className="flex items-baseline gap-gutter-xs">
                <span className={`font-label text-label-sm ${v.text}`}>{t("riskScore")}:</span>
                <span className={`font-headline text-headline-md tabular-nums ${v.tone}`}>{result.score} / 100</span>
              </div>
            </div>
            <div className="w-full h-2.5 bg-surface border border-border rounded-full overflow-hidden" role="progressbar" aria-valuenow={result.score} aria-valuemin={0} aria-valuemax={100}>
              <div className={`h-full ${v.bar}`} style={{ width: `${result.score}%` }} />
            </div>
            <div className="bg-surface border border-border rounded px-gutter-md py-gutter-sm flex flex-wrap items-center justify-between gap-gutter-sm">
              <span className="font-label text-label-sm text-text-secondary">{t("qr.extracted")}</span>
              <code className={`font-mono text-mono-sm break-all ${v.tone}`}>{result.url_defanged}</code>
            </div>
          </article>

          <div className="bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-lg">
            <div className="flex flex-col gap-gutter-sm">
              <h2 className="font-title text-title-md text-on-surface-panel">{t("qr.checks")}</h2>
              <ul className="flex flex-col gap-gutter-sm">
                {result.checks.map((c) => (
                  <li key={c.label} className="bg-surface border border-border rounded px-gutter-md py-gutter-sm flex items-center gap-gutter-sm">
                    <Icon name={CHECK[c.status][0]} className={`${CHECK[c.status][1]} shrink-0`} />
                    <span className="font-body text-body-md text-on-surface">{c.label}</span>
                  </li>
                ))}
              </ul>
            </div>
            <div className="flex flex-col gap-gutter-xs pt-gutter-sm border-t border-border">
              <h2 className="font-title text-title-md text-on-surface-panel">{t("qr.explanation")}</h2>
              <p className="font-body text-body-md text-text-secondary">{result.explanation}</p>
            </div>
            {result.chain?.length > 0 && (
              <div className="flex flex-col gap-gutter-sm pt-gutter-sm border-t border-border">
                <h2 className="font-title text-title-md text-on-surface-panel">{t("qr.chain")}</h2>
                <div className="flex flex-wrap items-center gap-gutter-sm">
                  {result.chain.map((c, i) => (
                    <div key={i} className="flex items-center gap-gutter-sm">
                      {i > 0 && <Icon name="arrow_forward" className="text-text-secondary" />}
                      <div className={`bg-surface border ${CHAIN_BOX[c.status]} rounded px-gutter-md py-gutter-xs flex items-center gap-gutter-xs`}>
                        <span className="font-label text-label-sm text-text-secondary">{i + 1}.</span>
                        <code className="font-mono text-mono-sm text-on-surface">{c.url}</code>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </section>
      )}
    </main>
  );
}
