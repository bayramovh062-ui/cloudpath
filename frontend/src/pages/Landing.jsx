import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { call } from "../api.js";
import { useApp } from "../state.jsx";
import { Btn, ErrorBox, Icon } from "../components/ui.jsx";

export default function Landing() {
  const { load } = useApp();
  const nav = useNavigate();
  const input = useRef();
  const [samples, setSamples] = useState([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [over, setOver] = useState(false);

  useEffect(() => {
    call("/samples").then(setSamples).catch((e) => setError(e.message));
  }, []);

  async function open(getData) {
    setError("");
    setBusy(true);
    try {
      await load(await getData());
      nav("/analiz");
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  const fromFile = (file) =>
    open(async () => {
      try {
        return JSON.parse(await file.text());
      } catch {
        throw new Error("Fayl düzgün JSON deyil.");
      }
    });

  return (
    <main className="flex-1 max-w-5xl w-full mx-auto px-gutter-xl py-section flex flex-col gap-section">
      <section className="flex flex-col gap-gutter-md max-w-3xl">
        <h1 className="font-display text-display-lg-mobile md:text-display-lg text-on-surface text-balance">
          Oğurlanmış girişdən bulud hesabının ələ keçirilməsinə qədər yol
        </h1>
        <p className="font-body text-body-lg text-text-secondary">
          İcazələri lokal backend-də offline analiz edir, düzəliş təklif edir və yolun bağlandığını yenidən yoxlayır.
        </p>
      </section>

      <ErrorBox>{error}</ErrorBox>

      <section
        onDragOver={(e) => { e.preventDefault(); setOver(true); }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); e.dataTransfer.files[0] && fromFile(e.dataTransfer.files[0]); }}
        className={`bg-surface-panel border-2 border-dashed ${over ? "border-accent-blue" : "border-border"} hover:border-accent-blue rounded p-section flex flex-col items-center text-center gap-gutter-md transition-colors duration-state-change`}
      >
        <Icon name="upload_file" size={28} className="text-text-secondary" />
        <div className="flex flex-col gap-gutter-xs">
          <p className="font-title text-title-md text-on-surface-panel">
            {busy ? "Analiz edilir..." : "IAM JSON faylını bura at"}
          </p>
          <p className="font-mono text-mono-sm text-text-secondary">aws iam get-account-authorization-details çıxışı</p>
          <p className="font-label text-label-sm text-warning-text inline-flex items-center gap-gutter-xs justify-center">
            <Icon name="warning" size={16} />Real AWS açarlarını, secret-ləri və ya canlı hesab ixracını YÜKLƏMƏYİN — yalnız sintetik/test məlumatı istifadə edin.
          </p>
        </div>
        <input ref={input} type="file" accept=".json,application/json" className="sr-only"
          onChange={(e) => e.target.files[0] && fromFile(e.target.files[0])} />
        <Btn variant="primary" disabled={busy} onClick={() => input.current.click()}>Fayl seç</Btn>
      </section>

      <section aria-label="Nümunə ssenarilər" className="grid grid-cols-1 md:grid-cols-3 gap-gutter-lg items-stretch">
        {samples.map((s) => (
          <article key={s.id} className="h-full bg-surface-panel border border-border rounded p-gutter-lg flex flex-col justify-between gap-gutter-lg hover:border-border-hover transition-colors duration-state-change">
            <div className="flex flex-col gap-gutter-sm">
              <header className="flex items-center gap-gutter-sm">
                <span className={`w-2 h-2 rounded-full shrink-0 ${s.id.endsWith("clean") ? "bg-success" : "bg-danger"}`} />
                <h2 className="font-title text-title-md text-on-surface-panel">{s.scenario || s.id}</h2>
              </header>
              <p className="font-body text-body-md text-text-secondary">{s.description}</p>
            </div>
            <footer>
              <Btn disabled={busy} onClick={() => open(() => call(`/samples/${s.id}`))}>Aç</Btn>
            </footer>
          </article>
        ))}
      </section>

      <section className="bg-surface-panel border border-border rounded px-gutter-md py-gutter-md flex items-center gap-gutter-sm">
        <Icon name="lock" className="text-text-secondary shrink-0" />
        <p className="font-body text-body-md text-text-secondary">
          Yalnız oxuma rejimi: alət AWS-ə qoşulmur, heç nə dəyişmir; yüklənən
          məlumat lokal backend tərəfindən analiz edilir və heç yerdə saxlanmır.
          Test məlumatları sintetikdir.
        </p>
      </section>
    </main>
  );
}
