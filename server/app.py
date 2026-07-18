"""HTTP service wrapping the redaction pipeline.

Design notes:

* Redaction is CPU-bound (~15 s, ~1.1 GB peak for a 12 MB document), so it runs in
  a **process** pool, not a thread pool -- the GIL would otherwise serialise every
  request behind one document. Worker count is derived from the host's cores and
  bounded by memory headroom rather than hard-coded.

* No degradation path. The service runs the same pipeline the CLI runs: full NER,
  full 168-part sweep, full leak verification. If a document cannot be processed
  the job fails loudly rather than silently returning a partially redacted file.

* Fail-closed download. `GET /download` is refused unless the job's leak gate and
  fidelity gate both passed, so a leaking artifact can never leave the service.
"""

from __future__ import annotations

import multiprocessing as mp
import os
import shutil
import tempfile
import time
import traceback
import uuid
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parent.parent
WORK = Path(os.environ.get("REDACTOR_WORK", tempfile.gettempdir())) / "redactor-jobs"
WORK.mkdir(parents=True, exist_ok=True)
MAX_UPLOAD_MB = int(os.environ.get("REDACTOR_MAX_UPLOAD_MB", "64"))
RETENTION_S = int(os.environ.get("REDACTOR_RETENTION_S", "3600"))

# Each worker peaks around 1.1 GB on a 12 MB document. Size the pool against real
# memory, not core count alone, so a burst of large uploads cannot OOM the host.
def _pool_size() -> int:
    cores = os.cpu_count() or 2
    try:
        total_gb = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30
    except (ValueError, OSError):
        total_gb = 4.0
    by_mem = max(1, int((total_gb * 0.6) // 1.5))
    return max(1, min(cores - 1 or 1, by_mem, 8))


POOL_SIZE = int(os.environ.get("REDACTOR_WORKERS", _pool_size()))


@dataclass
class Job:
    id: str
    filename: str
    status: str = "queued"          # queued | running | succeeded | failed | quarantined
    created: float = field(default_factory=time.time)
    stage: str = "queued"
    result: dict[str, Any] | None = None
    error: str | None = None
    future: Any = field(default=None, repr=False)

    @property
    def dir(self) -> Path:
        return WORK / self.id

    def public(self) -> dict:
        return {
            "job_id": self.id,
            "filename": self.filename,
            "status": self.status,
            "stage": self.stage,
            "elapsed": round(time.time() - self.created, 1),
            "result": self.result,
            "error": self.error,
        }


JOBS: dict[str, Job] = {}
EXECUTOR: ProcessPoolExecutor | None = None


# --------------------------------------------------------------------- worker

def _run_redaction(in_path: str, out_dir: str, key_hex: str) -> dict:
    """Executed in a separate process. Imports live here so the parent stays lean."""
    import json
    import sys

    sys.path.insert(0, str(ROOT))
    from redactor.arbitrate import Policy
    from redactor.evaluate import build_canary, evaluate_canary
    from redactor.pipeline import Pipeline, leak_probes, write_audit
    from redactor.verify import check
    from redactor.writeback import structural_parity

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    redacted = out / "redacted.docx"
    policy = Policy.load(ROOT / "policy" / "default.yaml")
    secret = bytes.fromhex(key_hex)

    t0 = time.time()
    res = Pipeline(policy, secret, use_ner=True).run(in_path, redacted)
    write_audit(res, out / "audit.jsonl")

    parity = structural_parity(in_path, redacted)
    parity_ok = all(v["delta"] == 0 for v in parity.values())

    probes = leak_probes(res)
    leak = check(redacted, probes)

    # The before -> after ledger. Hashes are not useful to a human reviewing their
    # own document, so the originals are returned; they never touch the audit log.
    ledger: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for d in res.decisions:
        if d.action != "REDACT" or not d.surrogate:
            continue
        if d.span.evidence.get("residual_token"):
            continue
        k = (d.span.text, d.span.pii_class.value)
        if k in seen:
            continue
        seen.add(k)
        c = res.pkg.plane.coord_at(d.span.start)
        ledger.append({
            "original": d.span.text[:120],
            "surrogate": d.surrogate[:120],
            "cls": d.span.pii_class.value,
            "conf": round(d.span.confidence, 2),
            "part": c.part.replace("word/", ""),
            "recognizer": d.span.recognizer,
        })
    ledger.sort(key=lambda r: (r["cls"], r["original"].lower()))

    suppressed: dict[str, int] = {}
    for d in res.decisions:
        if d.action == "SUPPRESS":
            reason = d.reason.split("(")[0].split(":")[0]
            suppressed[reason] = suppressed.get(reason, 0) + 1

    return {
        "elapsed": round(time.time() - t0, 1),
        "stats": {
            "parts_total": res.stats["parts_total"],
            "parts_scanned": res.stats["parts_scanned"],
            "plane_chars": res.stats["plane_chars"],
            "runs": res.stats["runs"],
            "paragraphs": res.stats["paragraphs"],
            "identities": res.stats["identities"],
            "redacted": res.stats["decisions"].get("REDACT", 0),
            "suppressed": res.stats["decisions"].get("SUPPRESS", 0),
            "multi_run": res.stats["spans_multi_run"],
            "per_class": res.stats["redacted_per_class"],
            "cross_modal": res.stats["cross_modal"],
            "discovery": res.stats["discovery_channels"],
        },
        "gates": {
            "fidelity": {"pass": parity_ok,
                         "detail": {k: v["delta"] for k, v in parity.items()}},
            "leak": {"pass": not leak.leaks,
                     "exact": len(leak.leaks),
                     "partial": len(leak.partial),
                     "surfaces": len(leak.surfaces_scanned),
                     "probes": len(probes)},
        },
        "suppressed_reasons": suppressed,
        "ledger": ledger,
        "meta": res.meta,
    }


def _finalise(job_id: str) -> None:
    job = JOBS.get(job_id)
    if job is None or job.future is None:
        return
    try:
        job.result = job.future.result()
        gates = job.result["gates"]
        if gates["leak"]["pass"] and gates["fidelity"]["pass"]:
            job.status, job.stage = "succeeded", "done"
        else:
            # Fail closed: the artifact exists but is never offered for download.
            job.status, job.stage = "quarantined", "failed gate"
    except Exception as exc:  # noqa: BLE001
        job.status, job.stage = "failed", "error"
        job.error = f"{type(exc).__name__}: {exc}"
        traceback.print_exc()


# ------------------------------------------------------------------- lifespan

app = FastAPI(title="PII Redaction Service", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
                   allow_headers=["*"])


@app.on_event("startup")
def _startup() -> None:
    global EXECUTOR
    ctx = mp.get_context("spawn")
    EXECUTOR = ProcessPoolExecutor(max_workers=POOL_SIZE, mp_context=ctx)
    print(f"[redactor] worker pool: {POOL_SIZE} processes")


@app.on_event("shutdown")
def _shutdown() -> None:
    if EXECUTOR:
        EXECUTOR.shutdown(wait=False, cancel_futures=True)


def _sweep() -> None:
    cutoff = time.time() - RETENTION_S
    for jid, job in list(JOBS.items()):
        if job.created < cutoff:
            shutil.rmtree(job.dir, ignore_errors=True)
            JOBS.pop(jid, None)


# ----------------------------------------------------------------- endpoints

@app.get("/api/health")
def health() -> dict:
    import spacy

    models = []
    for m in ("en_core_web_trf", "en_core_web_md", "en_core_web_sm"):
        try:
            spacy.util.get_package_path(m)
            models.append(m)
        except Exception:  # noqa: BLE001
            pass
    return {
        "ok": True,
        "workers": POOL_SIZE,
        "cores": os.cpu_count(),
        "models_available": models,
        "active_model": models[0] if models else None,
        "max_upload_mb": MAX_UPLOAD_MB,
        "queued": sum(1 for j in JOBS.values() if j.status == "queued"),
        "running": sum(1 for j in JOBS.values() if j.status == "running"),
    }


@app.post("/api/redact")
async def redact(background: BackgroundTasks,
                 file: UploadFile = File(...)) -> JSONResponse:
    if not file.filename or not file.filename.lower().endswith(".docx"):
        raise HTTPException(400, "Upload a .docx file. Other formats aren't supported yet.")

    jid = uuid.uuid4().hex[:16]
    job = Job(id=jid, filename=file.filename)
    job.dir.mkdir(parents=True, exist_ok=True)
    src = job.dir / "input.docx"

    size = 0
    limit = MAX_UPLOAD_MB * 1024 * 1024
    with src.open("wb") as fh:
        while chunk := await file.read(1 << 20):
            size += len(chunk)
            if size > limit:
                shutil.rmtree(job.dir, ignore_errors=True)
                raise HTTPException(
                    413, f"File is larger than the {MAX_UPLOAD_MB} MB limit.")
            fh.write(chunk)

    if size == 0:
        shutil.rmtree(job.dir, ignore_errors=True)
        raise HTTPException(400, "That file is empty.")

    key = os.environ.get("REDACTOR_KEY_HEX") or uuid.uuid4().hex * 2
    JOBS[jid] = job
    job.status, job.stage = "running", "ingesting"
    job.future = EXECUTOR.submit(_run_redaction, str(src), str(job.dir), key[:64])
    job.future.add_done_callback(lambda _f, j=jid: _finalise(j))
    background.add_task(_sweep)
    return JSONResponse({"job_id": jid, "status": "running"}, status_code=202)


@app.get("/api/jobs/{job_id}")
def job_status(job_id: str) -> dict:
    job = JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "That job has expired or never existed.")
    if job.status == "running" and job.future is not None and job.future.done():
        _finalise(job_id)
    return job.public()


@app.get("/api/jobs/{job_id}/download")
def download(job_id: str) -> FileResponse:
    job = JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "That job has expired or never existed.")
    if job.status == "quarantined":
        raise HTTPException(
            409, "This document failed a verification gate, so the redacted file "
                 "is withheld. Check the gate details in the job status.")
    if job.status != "succeeded":
        raise HTTPException(409, f"Job is {job.status}; nothing to download yet.")
    path = job.dir / "redacted.docx"
    if not path.exists():
        raise HTTPException(404, "The redacted file is no longer on disk.")
    stem = Path(job.filename).stem
    return FileResponse(path, filename=f"{stem}__redacted.docx",
                        media_type="application/vnd.openxmlformats-officedocument."
                                   "wordprocessingml.document")


@app.get("/api/jobs/{job_id}/audit")
def audit(job_id: str) -> FileResponse:
    job = JOBS.get(job_id)
    if job is None or not (job.dir / "audit.jsonl").exists():
        raise HTTPException(404, "No audit log for that job.")
    return FileResponse(job.dir / "audit.jsonl", filename=f"audit-{job_id}.jsonl",
                        media_type="application/x-ndjson")


# Static frontend last, so /api/* always wins.
WEB = ROOT / "web"
if WEB.exists():
    app.mount("/", StaticFiles(directory=str(WEB), html=True), name="web")
