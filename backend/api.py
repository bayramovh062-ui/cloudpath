"""CloudPath HTTP API.

Run from the backend folder:  uvicorn api:app --reload --port 8000
Interactive docs: http://localhost:8000/docs

The API is read-only and stateless: it analyses the IAM export you send and
returns findings; it never contacts AWS and stores nothing.
"""
import json
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from cloudpath.viewmodel import analyze_raw, verify_raw

MAX_BYTES = 5_000_000
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"

app = FastAPI(title="CloudPath API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def limit_body_size(request, call_next):
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BYTES:
        return JSONResponse({"detail": "Fayl çox böyükdür (maksimum 5 MB)."}, status_code=413)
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
            detail="IAM ixracı tanınmadı: 'aws iam get-account-authorization-details' çıxışı gözlənilir.",
        )
    try:
        return fn(raw)
    except (KeyError, TypeError, AttributeError, StopIteration) as exc:
        raise HTTPException(status_code=422, detail=f"IAM JSON strukturu səhvdir: {exc!r}") from exc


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
        raise HTTPException(status_code=404, detail="Belə nümunə yoxdur.")
    return json.loads(sample["path"].read_text(encoding="utf-8"))


@app.post("/analyze")
def analyze_endpoint(raw: dict = Body(...)):
    return _run(analyze_raw, raw)


@app.post("/verify")
def verify_endpoint(raw: dict = Body(...)):
    return _run(verify_raw, raw)


# Ground truth for the synthetic scenarios (same numbers the test suite asserts).
EXPECTED_FINDINGS = {
    "scenario_a_lambda_privesc": 1,
    "scenario_b_iam_permissions": 3,
    "scenario_c_clean": 0,
}


@app.get("/results")
def results():
    """Measured results over the synthetic scenarios, computed live (nothing is hard-coded).

    `qr_guard` is null until the QR-Guard module and its test set exist.
    """
    rows = []
    for sample_id, sample in _samples().items():
        raw = json.loads(sample["path"].read_text(encoding="utf-8"))
        result = verify_raw(raw)
        found = result["before"]["summary"]["findings"]
        expected = EXPECTED_FINDINGS.get(sample_id)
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
    return {"scenarios": rows, "qr_guard": None}
