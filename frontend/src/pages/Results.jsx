import { useEffect, useState } from "react";
import { call } from "../api.js";
import { usePrefs } from "../i18n.jsx";
import { ErrorBox, Icon } from "../components/ui.jsx";

const TH = "px-gutter-lg py-gutter-sm font-label text-label-sm text-text-secondary";
const TD = "px-gutter-lg py-gutter-md font-body text-body-md tabular-nums";
const dash = (v) => (v === null || v === undefined ? "—" : v);

export default function Results() {
  const { t } = usePrefs();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    call("/results").then(setData).catch((e) => setError(e.message));
  }, []);

  const steps = [
    ["download", t("res.step1t"), t("res.step1x")],
    ["hub", t("res.step2t"), t("res.step2x")],
    ["shield", t("res.step3t"), t("res.step3x")],
    ["verified", t("res.step4t"), t("res.step4x")],
  ];
  const honest = [t("res.honest1"), t("res.honest2"), t("res.honest3"), t("res.honest4")];

  return (
    <main className="flex-1 max-w-7xl w-full mx-auto px-gutter-xl py-gutter-xl flex flex-col gap-gutter-xl">
      <section className="flex flex-col gap-gutter-xs">
        <h1 className="font-headline text-headline-md text-on-surface">{t("res.title")}</h1>
        <p className="font-body text-body-md text-text-secondary">
          {t("res.subtitle")}
        </p>
      </section>

      <ErrorBox>{error}</ErrorBox>

      <section className="bg-surface-panel border border-border rounded overflow-hidden">
        <div className="px-gutter-lg py-gutter-md border-b border-border">
          <h2 className="font-title text-title-md text-on-surface-panel">{t("res.tableTitle")}</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border bg-surface-muted">
                {[t("res.colScenario"), t("res.colPaths"), t("res.colBefore"), t("res.colAfter"), t("res.colClosed"), t("res.colFp"), t("res.colMissed")].map((h) => (
                  <th key={h} scope="col" className={TH}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {(data?.scenarios || []).map((r) => (
                <tr key={r.id}>
                  <td className={`${TD} font-title text-title-md text-on-surface-panel`}>{r.scenario}</td>
                  <td className={`${TD} text-on-surface`}>{r.paths}</td>
                  <td className={`${TD} ${r.score_before ? "text-danger-text" : "text-success-text"}`}>{r.score_before}</td>
                  <td className={`${TD} ${r.score_after ? "text-danger-text" : "text-success-text"}`}>{r.score_after}</td>
                  <td className={TD}>
                    <span className={`inline-flex items-center gap-gutter-xs font-label text-label-sm ${r.closed ? "text-success-text" : "text-danger-text"}`}>
                      <Icon name={r.closed ? "check_circle" : "cancel"} />
                      {r.closed ? (r.paths === 0 ? t("res.clean") : t("res.yes")) : t("res.no")}
                    </span>
                  </td>
                  <td className={`${TD} text-text-secondary`}>{dash(r.false_positives)}</td>
                  <td className={`${TD} text-text-secondary`}>{dash(r.missed)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-gutter-lg items-stretch">
        <article className="h-full bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
          <h2 className="font-title text-title-md text-on-surface-panel">{t("res.qrTitle")}</h2>
          {data?.qr_guard ? (
            <pre className="font-mono text-mono-sm text-text-secondary">{JSON.stringify(data.qr_guard, null, 2)}</pre>
          ) : (
            <p className="font-body text-body-md text-text-secondary">
              {t("res.qrMissing")}
            </p>
          )}
        </article>

        <article className="h-full bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
          <header className="flex items-center gap-gutter-sm">
            <Icon name="info" size={20} className="text-accent-blue" />
            <h2 className="font-title text-title-md text-on-surface-panel">{t("res.honestTitle")}</h2>
          </header>
          <ul className="flex flex-col gap-gutter-sm">
            {honest.map((item) => (
              <li key={item} className="flex items-center gap-gutter-sm">
                <span className="w-1.5 h-1.5 rounded-full bg-accent-blue shrink-0" />
                <span className="font-body text-body-md text-text-secondary">{item}</span>
              </li>
            ))}
          </ul>
        </article>
      </section>

      <section className="bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
        <h2 className="font-title text-title-md text-on-surface-panel">{t("res.howTitle")}</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-gutter-md">
          {steps.map(([icon, title, text], i) => (
            <div key={title} className="bg-surface border border-border rounded p-gutter-md flex items-center gap-gutter-sm">
              <Icon name={icon} size={20} className={i === 3 ? "text-success-text shrink-0" : "text-accent-blue shrink-0"} />
              <div className="flex flex-col">
                <span className="font-title text-title-md text-on-surface">{title}</span>
                <span className="font-body text-body-md text-text-secondary">{text}</span>
              </div>
            </div>
          ))}
        </div>
      </section>
    </main>
  );
}
