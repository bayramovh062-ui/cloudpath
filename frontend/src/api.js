// VITE_API_URL (if set in Vercel) wins; otherwise production build uses the
// Render backend and local dev (`npm run dev`) uses localhost:8000.
const RENDER_API = "https://cloudpath-y2jj.onrender.com";
export const API = (
  import.meta.env.VITE_API_URL || (import.meta.env.PROD ? RENDER_API : "http://localhost:8000")
).replace(/\/+$/, "");

// Send a file as the raw request body (used for QR images).
export async function callBinary(path, file) {
  let res;
  try {
    res = await fetch(API + path, {
      method: "POST",
      headers: { "Content-Type": file.type || "application/octet-stream" },
      body: file,
    });
  } catch {
    throw new Error("Backend-ə qoşulmaq olmur. `uvicorn api:app --port 8000` işləyir?");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.detail || "Xəta baş verdi");
    err.status = res.status;
    throw err;
  }
  return data;
}

export async function call(path, body) {
  const init = body
    ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }
    : undefined;
  let res;
  try {
    res = await fetch(API + path, init);
  } catch {
    throw new Error("Backend-ə qoşulmaq olmur. `uvicorn api:app --port 8000` işləyir?");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.detail || "Xəta baş verdi");
    err.status = res.status;
    throw err;
  }
  return data;
}

// Download a report file built server-side from the current analysis result.
// findingIds === null exports all findings; an array exports only those ids
// (used to reflect the active UI filters).
export async function downloadReport(result, findingIds, format) {
  let res;
  try {
    res = await fetch(API + "/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ result, finding_ids: findingIds, format }),
    });
  } catch {
    throw new Error("Backend-ə qoşulmaq olmur. `uvicorn api:app --port 8000` işləyir?");
  }
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data.detail || "Hesabat yaradıla bilmədi.");
  }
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
