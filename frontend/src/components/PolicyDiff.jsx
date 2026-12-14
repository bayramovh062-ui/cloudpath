import { Policy } from "./ui.jsx";

const CHANGE = {
  added: { label: "Əlavə edildi", cls: "bg-success-surface text-success-text border-success" },
  removed: { label: "Silindi", cls: "bg-danger-surface text-danger-text border-danger" },
  changed: { label: "Dəyişdirildi", cls: "bg-warning-surface text-warning-text border-warning" },
};
const BORDER = { added: "border-success", removed: "border-danger", changed: "border-warning" };

function Doc({ doc }) {
  return doc ? <Policy doc={doc} /> : <p className="font-label text-label-sm text-text-secondary italic">sənəd yoxdur</p>;
}

// Renders the statement/policy-level diff produced by the backend for one
// guardrail: which policies were added, removed or changed for the principal.
export default function PolicyDiff({ diff }) {
  if (!diff || diff.length === 0) {
    return (
      <p className="font-label text-label-sm text-text-secondary">
        Siyasət dəyişikliyi aşkarlanmadı.
      </p>
    );
  }
  return (
    <div className="flex flex-col gap-gutter-sm">
      {diff.map((d, i) => {
        const meta = CHANGE[d.change] || CHANGE.changed;
        return (
          <div key={`${d.change}:${d.policy_name}:${i}`} className={`border rounded p-gutter-sm flex flex-col gap-gutter-xs ${BORDER[d.change] || "border-border"}`}>
            <div className="flex flex-wrap items-center gap-gutter-xs">
              <span className={`inline-flex px-2 py-0.5 rounded-sm font-label text-label-sm border ${meta.cls}`}>
                {meta.label}
              </span>
              <code className="font-mono text-mono-sm text-on-surface-panel">{d.policy_name}</code>
            </div>
            {d.change === "changed" ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-sm">
                <div className="flex flex-col gap-gutter-xs">
                  <span className="font-label text-label-sm text-danger-text">Əvvəl</span>
                  <Doc doc={d.before} />
                </div>
                <div className="flex flex-col gap-gutter-xs">
                  <span className="font-label text-label-sm text-success-text">Sonra</span>
                  <Doc doc={d.after} />
                </div>
              </div>
            ) : (
              <Doc doc={d.after || d.before} />
            )}
          </div>
        );
      })}
    </div>
  );
}
