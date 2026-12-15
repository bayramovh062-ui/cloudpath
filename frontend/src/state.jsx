import { createContext, useContext, useEffect, useRef, useState } from "react";
import { call } from "./api.js";
import { usePrefs } from "./i18n.jsx";

const Ctx = createContext(null);
export const useApp = () => useContext(Ctx);

export function AppProvider({ children }) {
  const { lang } = usePrefs();
  const [raw, setRaw] = useState(null);
  const [result, setResult] = useState(null);
  const [fixed, setFixed] = useState(null);
  const fixedRef = useRef(null);
  fixedRef.current = fixed;

  async function load(data) {
    const analysis = await call("/analyze", data);
    setRaw(data);
    setResult(analysis);
    setFixed(null);
    fixedRef.current = null;
  }

  async function fix() {
    const verified = await call("/verify", raw);
    setFixed(verified);
    fixedRef.current = verified;
    return verified;
  }

  // Backend narratives (finding stories, replay steps, risk note) are
  // generated per request language — re-run the analysis when it changes so
  // already-loaded results are re-fetched in the newly selected language.
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    if (!raw) return;
    let cancelled = false;
    (async () => {
      const analysis = await call("/analyze", raw);
      if (cancelled) return;
      setResult(analysis);
      if (fixedRef.current) {
        const verified = await call("/verify", raw);
        if (!cancelled) setFixed(verified);
      }
    })().catch(() => {});
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lang]);

  return <Ctx.Provider value={{ raw, result, fixed, load, fix }}>{children}</Ctx.Provider>;
}
