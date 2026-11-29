import { useEffect, useState } from "react";
import { call } from "../api.js";
import { ErrorBox, Icon } from "../components/ui.jsx";

const TH = "px-gutter-lg py-gutter-sm font-label text-label-sm text-text-secondary";
const TD = "px-gutter-lg py-gutter-md font-body text-body-md tabular-nums";
const dash = (v) => (v === null || v === undefined ? "—" : v);

const STEPS = [
  ["download", "İxrac", "IAM JSON çıxışı"],
  ["hub", "Analiz", "Qrafikdə yol axtarışı"],
  ["shield", "Düzəliş", "Deny guardrail əlavəsi"],
  ["verified", "Yenidən yoxlama", "Yolun bağlanması təsdiqi"],
];

export default function Results() {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    call("/results").then(setData).catch((e) => setError(e.message));
  }, []);

  return (
    <main className="flex-1 max-w-7xl w-full mx-auto px-gutter-xl py-gutter-xl flex flex-col gap-gutter-xl">
      <section className="flex flex-col gap-gutter-xs">
        <h1 className="font-headline text-headline-md text-on-surface">Qiymətləndirmə nəticələri</h1>
        <p className="font-body text-body-md text-text-secondary">
          Sintetik AWS IAM test ssenariləri üzrə ölçmələr. Rəqəmlər hər açılışda analizdən canlı hesablanır.
        </p>
      </section>

      <ErrorBox>{error}</ErrorBox>

      <section className="bg-surface-panel border border-border rounded overflow-hidden">
        <div className="px-gutter-lg py-gutter-md border-b border-border">
          <h2 className="font-title text-title-md text-on-surface-panel">IAM Ssenari Qiymətləndirməsi</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border bg-surface-muted">
                {["Ssenari", "Tapılan yol", "Risk balı əvvəl", "Risk balı sonra", "Yol bağlandı?", "Yalançı müsbət", "Buraxılmış"].map((h) => (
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
                      {r.closed ? (r.paths === 0 ? "Təmiz" : "Bəli") : "Xeyr"}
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
          <h2 className="font-title text-title-md text-on-surface-panel">QR-Guard Yoxlama Nəticələri</h2>
          {data?.qr_guard ? (
            <pre className="font-mono text-mono-sm text-text-secondary">{JSON.stringify(data.qr_guard, null, 2)}</pre>
          ) : (
            <p className="font-body text-body-md text-text-secondary">
              QR-Guard modulu hələ qurulmayıb, ona görə test linkləri üzrə nəticə yoxdur. Modul və test seti hazır olanda
              burada ölçülmüş say görünəcək.
            </p>
          )}
        </article>

        <article className="h-full bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
          <header className="flex items-center gap-gutter-sm">
            <Icon name="info" size={20} className="text-accent-blue" />
            <h2 className="font-title text-title-md text-on-surface-panel">Dürüst qeydlər</h2>
          </header>
          <ul className="flex flex-col gap-gutter-sm">
            {[
              "Test məlumatları sintetikdir",
              "Alət tam offline və yalnız oxuma rejimindədir",
              "Oxşar alətlər var (PMapper, Prowler, Cloudsplaining)",
              "Yalançı müsbət və buraxılmış sayı yalnız bilinən sintetik ssenarilər üçün hesablanır",
            ].map((t) => (
              <li key={t} className="flex items-center gap-gutter-sm">
                <span className="w-1.5 h-1.5 rounded-full bg-accent-blue shrink-0" />
                <span className="font-body text-body-md text-text-secondary">{t}</span>
              </li>
            ))}
          </ul>
        </article>
      </section>

      <section className="bg-surface-panel border border-border rounded p-gutter-lg flex flex-col gap-gutter-md">
        <h2 className="font-title text-title-md text-on-surface-panel">Necə işləyir</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-gutter-md">
          {STEPS.map(([icon, title, text], i) => (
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
