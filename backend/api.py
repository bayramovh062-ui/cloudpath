"""CloudPath HTTP API.

Run from the backend folder:  uvicorn api:app --reload --port 8000
Interactive docs: http://localhost:8000/docs

The API is read-only and stateless: it analyses the IAM export you send and
returns findings; it never contacts AWS and stores nothing.
"""
import json
import os
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from cloudpath.i18n import pick, set_lang
from cloudpath.report import build_json_report, build_markdown_report
from cloudpath.viewmodel import analyze_raw, verify_raw
from qrguard.decode import DecodeError, decode_qr
from qrguard.service import check_url, evaluate

MAX_BYTES = 5_000_000
# Live mode makes the server fetch user-supplied URLs. Disabled by default:
# only an explicit ALLOW_LIVE=1 enables it (missing or invalid values stay off).
ALLOW_LIVE = os.getenv("ALLOW_LIVE", "0").strip().lower() == "1"
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"

# Vercel preview deployments get a new URL on every deploy, and git-connected
# projects also get a stable <project>-git-<branch>-<scope>.vercel.app alias
# (branch names may contain hyphens, deployment ids never do), so match the
# project's own URL patterns instead of listing each one by hand.
VERCEL_PREVIEW_REGEX = (
    r"https://cloudpath-(?:[a-z0-9]+|git-[a-z0-9-]+)-bayramovh062-8754s-projects\.vercel\.app"
)

app = FastAPI(title="CloudPath API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=VERCEL_PREVIEW_REGEX,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        *[o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()],
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def limit_body_size(request, call_next):
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BYTES:
        return JSONResponse({"detail": pick(
            "Fayl çox böyükdür (maksimum 5 MB).",
            "File is too large (maximum 5 MB).",
        )}, status_code=413)
    return await call_next(request)


@app.middleware("http")
async def localize(request, call_next):
    """Set the UI language for this request from ?lang=az|en (default az).

    Registered last so it runs outermost: every endpoint — including error
    responses — sees the language.
    """
    set_lang(request.query_params.get("lang"))
    return await call_next(request)


def _samples() -> dict:
    samples = {}
    for path in sorted(FIXTURES.glob("scenario_*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        meta = data.get("_meta", {})
        samples[path.stem] = {
            "id": path.stem,
            "scenario": meta.get("scenario"),
            "description": meta.get("description", ""),
            "path": path,
        }
    return samples


def _run(fn, raw):
    if not isinstance(raw, dict) or not any(
        key in raw for key in ("UserDetailList", "RoleDetailList", "Policies")
    ):
        raise HTTPException(
            status_code=422,
            detail=pick(
                "IAM ixracı tanınmadı: 'aws iam get-account-authorization-details' çıxışı gözlənilir.",
                "IAM export not recognised: expected 'aws iam get-account-authorization-details' output.",
            ),
        )
    try:
        return fn(raw)
    except (KeyError, TypeError, AttributeError, StopIteration) as exc:
        raise HTTPException(status_code=422, detail=pick(
            f"IAM JSON strukturu səhvdir: {exc!r}",
            f"IAM JSON structure is invalid: {exc!r}",
        )) from exc


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/samples")
def list_samples():
    return [{k: v for k, v in s.items() if k != "path"} for s in _samples().values()]


@app.get("/samples/{sample_id}")
def get_sample(sample_id: str):
    sample = _samples().get(sample_id)
    if sample is None:
        raise HTTPException(status_code=404, detail=pick("Belə nümunə yoxdur.", "No such sample."))
    return json.loads(sample["path"].read_text(encoding="utf-8"))


@app.post("/analyze")
def analyze_endpoint(raw: dict = Body(...)):
    return _run(analyze_raw, raw)


@app.post("/verify")
def verify_endpoint(raw: dict = Body(...)):
    return _run(verify_raw, raw)


class ReportRequest(BaseModel):
    """Report export: the analysis result the UI already has, plus optional
    finding ids matching the active filters (None = all findings)."""

    result: dict
    finding_ids: list[str] | None = None
    format: str = "json"  # "json" | "md"


@app.post("/report")
def report_endpoint(req: ReportRequest):
    fmt = req.format.lower()
    if fmt == "json":
        body = json.dumps(
            build_json_report(req.result, req.finding_ids), ensure_ascii=False, indent=2
        )
        media = "application/json"
        ext = "json"
    elif fmt in ("md", "markdown"):
        body = build_markdown_report(req.result, req.finding_ids)
        media = "text/markdown; charset=utf-8"
        ext = "md"
    else:
        raise HTTPException(status_code=422, detail=pick(
            "Format yalnız 'json' və ya 'md' ola bilər.",
            "Format must be 'json' or 'md'.",
        ))
    return Response(
        content=body,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="cloudpath-report.{ext}"'},
    )


def _expected_count(meta: dict):
    """Expected finding count from a fixture's `_meta.expected_findings`.

    Accepts a list of finding descriptions (its length is the expected count)
    or a plain integer. Missing or malformed metadata returns None so callers
    can report 'unknown' instead of inventing an expectation.
    """
    value = meta.get("expected_findings")
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, list):
        return len(value)
    return None


@app.get("/results")
def results():
    """Measured results over the synthetic scenarios, computed live (nothing is hard-coded).

    `qr_guard` is the measured result of the offline QR-Guard analyser on
    fixtures/qr_links.json (null if that file is missing).
    """
    rows = []
    for sample_id, sample in _samples().items():
        raw = json.loads(sample["path"].read_text(encoding="utf-8"))
        result = verify_raw(raw)
        found = result["before"]["summary"]["findings"]
        expected = _expected_count(raw.get("_meta", {}))
        rows.append(
            {
                "id": sample_id,
                "scenario": sample["scenario"] or sample_id,
                "paths": found,
                "score_before": result["score_before"],
                "score_after": result["score_after"],
                "closed": result["after"]["summary"]["findings"] == 0,
                "false_positives": None if expected is None else max(0, found - expected),
                "missed": None if expected is None else max(0, expected - found),
            }
        )
    qr_set = FIXTURES / "qr_links.json"
    return {"scenarios": rows, "qr_guard": evaluate(qr_set) if qr_set.exists() else None}


@app.post("/qr/decode")
async def qr_decode(request: Request, live: bool = False):
    """Body = raw image bytes (PNG/JPG/WEBP) of a QR code. Reads the link and checks it.

    The page behind the link is never opened (offline unless live=true).
    """
    body = await request.body()
    if len(body) > MAX_BYTES:
        raise HTTPException(status_code=413, detail=pick(
            "Şəkil çox böyükdür (maksimum 5 MB).",
            "Image is too large (maximum 5 MB).",
        ))
    try:
        text = decode_qr(body)
    except DecodeError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        return check_url(text, live=live and ALLOW_LIVE)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=pick(
            "QR kodun içindəkilər http/https linki deyil, ona görə yoxlanmadı.",
            "The QR code does not contain an http/https link, so it was not checked.",
        )) from exc


class QrRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    live: bool = False  # True: follow redirects and look up domain age (network access)


@app.post("/qr/check")
def qr_check(req: QrRequest):
    """Check a link without opening the page. Offline unless live=true."""
    try:
        return check_url(req.url, live=req.live and ALLOW_LIVE)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
