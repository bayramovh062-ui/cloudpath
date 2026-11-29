import { createContext, useContext, useState } from "react";
import { call } from "./api.js";

const Ctx = createContext(null);
export const useApp = () => useContext(Ctx);

export function AppProvider({ children }) {
  const [raw, setRaw] = useState(null);
  const [result, setResult] = useState(null);
  const [fixed, setFixed] = useState(null);

  async function load(data) {
    const analysis = await call("/analyze", data);
    setRaw(data);
    setResult(analysis);
    setFixed(null);
  }

  async function fix() {
    const verified = await call("/verify", raw);
    setFixed(verified);
    return verified;
  }

  return <Ctx.Provider value={{ raw, result, fixed, load, fix }}>{children}</Ctx.Provider>;
}
