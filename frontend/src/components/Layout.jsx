import { NavLink, Outlet, useLocation } from "react-router-dom";

const FLOW = ["/", "/analiz", "/duzelis"];
const link = (active) =>
  `font-label text-label-lg transition-colors duration-state-change ${
    active ? "text-accent-blue" : "text-text-secondary hover:text-on-surface"
  }`;

export default function Layout() {
  const { pathname } = useLocation();
  const inFlow = FLOW.includes(pathname) || pathname.startsWith("/replay");
  return (
    <div className="min-h-screen flex flex-col">
      <header className="border-b border-border bg-surface">
        <div className="max-w-7xl mx-auto px-gutter-xl h-16 flex items-center justify-between">
          <NavLink to="/" className="font-headline text-headline-md text-on-surface tracking-tight">CloudPath</NavLink>
          <nav aria-label="Əsas naviqasiya" className="flex items-center gap-gutter-xl">
            <NavLink to="/" className={link(inFlow)}>Analiz</NavLink>
            <NavLink to="/qr-guard" className={({ isActive }) => link(isActive)}>QR-Guard</NavLink>
            <NavLink to="/netice" className={({ isActive }) => link(isActive)}>Nəticələr</NavLink>
          </nav>
        </div>
      </header>
      <Outlet />
    </div>
  );
}
