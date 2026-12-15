import { currentLang, translate } from "./i18n.jsx";

// VITE_API_URL (if set in Vercel) wins; otherwise production build uses the
// Render backend and local dev (`npm run dev`) uses localhost:8000.
const RENDER_API = "https://cloudpath-y2jj.onrender.com";
export const API = (
  import.meta.env.VITE_API_URL || (import.meta.env.PROD ? RENDER_API : "http://localhost:8000")
).replace(/\/+$/, "");

// Append the active UI language so backend-generated narratives (finding
// stories, replay steps, QR-Guard checks, error details) come back localized.
function withLang(path) {
  const sep = path.includes("?") ? "&" : "?";
  return `${path}${sep}lang=${currentLang()}`;
}

function apiError(message, status) {
  const err = new Error(message);
  err.status = status;
  return err;
}

async function parseError(res) {
  const data = await res.json().catch(() => ({}));
  return apiError(
    data.detail || translate(currentLang(), "err.generic"),
    res.status
  );
}

// Send a file as the raw request body (used for QR images).
export async function callBinary(path, file) {
  let res;
  try {
    res = await fetch(API + withLang(path), {
      method: "POST",
      headers: { "Content-Type": file.type || "application/octet-stream" },
      body: file,
    });
  } catch {
    throw new Error(translate(currentLang(), "err.backend"));
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw apiError(data.detail || translate(currentLang(), "err.generic"), res.status);
  return data;
}

export async function call(path, body) {
  const init = body
    ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }
    : undefined;
  let res;
  try {
    res = await fetch(API + withLang(path), init);
  } catch {
    throw new Error(translate(currentLang(), "err.backend"));
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw apiError(data.detail || translate(currentLang(), "err.generic"), res.status);
  return data;
}

// Download a report file built server-side from the current analysis result.
// findingIds === null exports all findings; an array exports only those ids
// (used to reflect the active UI filters).
export async function downloadReport(result, findingIds, format) {
  let res;
  try {
    res = await fetch(API + withLang("/report"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ result, finding_ids: findingIds, format }),
    });
  } catch {
    throw new Error(translate(currentLang(), "err.backend"));
  }
  if (!res.ok) throw await parseError(res);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `cloudpath-report.${format === "md" ? "md" : "json"}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
