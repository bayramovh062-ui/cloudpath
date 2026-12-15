const SEV_CLS = {
  critical: { border: "border-l-danger", badge: "bg-danger-surface text-on-danger-surface", key: "sev.critical" },
  high: { border: "border-l-warning", badge: "bg-warning-surface text-on-warning-surface", key: "sev.high" },
  medium: { border: "border-l-warning", badge: "bg-warning-surface text-on-warning-surface", key: "sev.medium" },
};

// Severity metadata: classes are theme-aware Tailwind classes; the label is
// localized through the active language.
export function sevInfo(severity, t) {
  const s = SEV_CLS[severity] || SEV_CLS.medium;
  return { label: t(s.key), border: s.border, badge: s.badge };
}

export const Icon = ({ name, size = 18, className = "" }) => (
  <span className={`material-symbols-outlined ${className}`} style={{ fontSize: size }} aria-hidden="true">
    {name}
  </span>
);

const BASE =
  "inline-flex items-center justify-center gap-2 rounded font-label text-label-lg transition-colors duration-state-change ease-out focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-blue disabled:opacity-50 disabled:pointer-events-none";
const VARIANTS = {
  primary: "px-4 py-2.5 bg-primary text-on-primary hover:bg-accent-blue",
  secondary: "px-3.5 py-2 bg-surface border border-border text-on-surface hover:border-accent-blue hover:text-accent-blue",
  success: "px-4 py-2.5 bg-success text-on-success hover:bg-success-text",
};

export function Btn({ variant = "secondary", className = "", children, ...rest }) {
  return (
    <button type="button" className={`${BASE} ${VARIANTS[variant]} ${className}`} {...rest}>
      {children}
    </button>
  );
}

export const Policy = ({ doc }) => (
  <pre className="bg-surface-muted border border-border rounded p-gutter-sm font-mono text-mono-sm text-on-surface-muted overflow-x-auto">
    {JSON.stringify(doc, null, 2)}
  </pre>
);

export const ErrorBox = ({ children }) =>
  children ? (
    <div className="bg-danger-surface border border-danger rounded px-gutter-md py-gutter-sm text-body-md text-on-danger-surface">
      {children}
    </div>
  ) : null;

export const Stat = ({ label, value, big, tone = "text-on-surface" }) => (
  <div className="bg-surface border border-border rounded px-gutter-md py-gutter-sm flex flex-col gap-gutter-xs">
    <span className="font-label text-label-sm text-text-secondary">{label}</span>
    <span className={`tabular-nums ${big ? "font-display text-display-lg-mobile" : "font-headline text-headline-md"} ${tone}`}>
      {value}
    </span>
  </div>
);
