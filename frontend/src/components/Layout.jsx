import { NavLink, Outlet, useLocation } from "react-router-dom";
import { usePrefs } from "../i18n.jsx";
import { Icon } from "./ui.jsx";

const FLOW = ["/", "/analiz", "/duzelis"];
const link = (active) =>
  `font-label text-label-lg transition-colors duration-state-change ${
    active ? "text-accent-blue" : "text-text-secondary hover:text-on-surface"
  }`;

function LangSwitch() {
  const { lang, setLang, t } = usePrefs();
  return (
    <div role="group" aria-label={t("lang.label")} className="inline-flex items-center bg-surface border border-border rounded p-gutter-xs gap-gutter-xs">
      {["az", "en"].map((l) => (
        <button
          key={l}
          type="button"
          lang={l}
          aria-pressed={lang === l}
          onClick={() => setLang(l)}
          className={`px-2.5 py-1 rounded-sm font-label text-label-sm uppercase transition-colors duration-state-change ${
            lang === l ? "bg-primary text-on-primary" : "text-text-secondary hover:text-on-surface"
          }`}
        >
          {l}
        </button>
      ))}
    </div>
  );
}

function ThemeSwitch() {
  const { theme, setTheme, t } = usePrefs();
  const dark = theme === "dark";
  return (
    <button
      type="button"
      onClick={() => setTheme(dark ? "light" : "dark")}
      aria-label={dark ? t("theme.toLight") : t("theme.toDark")}
      title={dark ? t("theme.toLight") : t("theme.toDark")}
      className="inline-flex items-center justify-center w-9 h-9 rounded bg-surface border border-border text-text-secondary hover:text-on-surface hover:border-accent-blue transition-colors duration-state-change"
    >
      <Icon name={dark ? "light_mode" : "dark_mode"} size={18} />
    </button>
  );
}

export default function Layout() {
  const { pathname } = useLocation();
  const { t } = usePrefs();
  const inFlow = FLOW.includes(pathname) || pathname.startsWith("/replay");
  return (
    <div className="min-h-screen flex flex-col">
      <header className="border-b border-border bg-surface">
        <div className="max-w-7xl mx-auto px-gutter-xl h-16 flex items-center justify-between gap-gutter-md">
          <NavLink to="/" className="font-headline text-headline-md text-on-surface tracking-tight shrink-0">CloudPath</NavLink>
          <nav aria-label={t("nav.aria")} className="flex items-center gap-gutter-md md:gap-gutter-xl">
            <NavLink to="/" className={link(inFlow)}>{t("nav.home")}</NavLink>
            <NavLink to="/qr-guard" className={({ isActive }) => link(isActive)}>{t("nav.qr")}</NavLink>
            <NavLink to="/netice" className={({ isActive }) => link(isActive)}>{t("nav.results")}</NavLink>
            <LangSwitch />
            <ThemeSwitch />
          </nav>
        </div>
      </header>
      <Outlet />
    </div>
  );
}
