import { usePrefs } from "../i18n.jsx";
import { Policy } from "./ui.jsx";

const CHANGE_CLS = {
  added: "bg-success-surface text-success-text border-success",
  removed: "bg-danger-surface text-danger-text border-danger",
  changed: "bg-warning-surface text-warning-text border-warning",
};
const BORDER = { added: "border-success", removed: "border-danger", changed: "border-warning" };

function Doc({ doc, noDoc }) {
  return doc ? <Policy doc={doc} /> : <p className="font-label text-label-sm text-text-secondary italic">{noDoc}</p>;
}

// Renders the statement/policy-level diff produced by the backend for one
// guardrail: which policies were added, removed or changed for the principal.
export default function PolicyDiff({ diff }) {
  const { t } = usePrefs();
  if (!diff || diff.length === 0) {
    return (
      <p className="font-label text-label-sm text-text-secondary">
        {t("diff.none")}
      </p>
    );
  }
  return (
    <div className="flex flex-col gap-gutter-sm">
      {diff.map((d, i) => {
        const cls = CHANGE_CLS[d.change] || CHANGE_CLS.changed;
        return (
          <div key={`${d.change}:${d.policy_name}:${i}`} className={`border rounded p-gutter-sm flex flex-col gap-gutter-xs ${BORDER[d.change] || "border-border"}`}>
            <div className="flex flex-wrap items-center gap-gutter-xs">
              <span className={`inline-flex px-2 py-0.5 rounded-sm font-label text-label-sm border ${cls}`}>
                {t(`diff.${d.change === "added" || d.change === "removed" ? d.change : "changed"}`)}
              </span>
              <code className="font-mono text-mono-sm text-on-surface-panel">{d.policy_name}</code>
            </div>
            {d.change === "changed" ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-sm">
                <div className="flex flex-col gap-gutter-xs">
                  <span className="font-label text-label-sm text-danger-text">{t("fixed.before")}</span>
                  <Doc doc={d.before} noDoc={t("diff.noDoc")} />
                </div>
                <div className="flex flex-col gap-gutter-xs">
                  <span className="font-label text-label-sm text-success-text">{t("fixed.after")}</span>
                  <Doc doc={d.after} noDoc={t("diff.noDoc")} />
                </div>
              </div>
            ) : (
              <Doc doc={d.after || d.before} noDoc={t("diff.noDoc")} />
            )}
          </div>
        );
      })}
    </div>
  );
}
