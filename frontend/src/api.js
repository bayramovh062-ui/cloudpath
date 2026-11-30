export const API = import.meta.env.VITE_API_URL || "http://localhost:8000";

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
