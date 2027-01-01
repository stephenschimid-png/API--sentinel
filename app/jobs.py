"""Background scans: one worker, results kept in memory, local lab only."""

import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, UploadFile

from app.core.gate import Authorization, Gate
from app.scanner import SpecError, load_spec, scan
from app.testing.auth_check import check_auth
from app.testing.response_check import check_responses

LAB_PORT = 9000  # the only port a web request can make Sentinel test
MAX_JOBS = 20
router = APIRouter(prefix="/jobs")
pool = ThreadPoolExecutor(max_workers=1)
jobs: dict[str, dict] = {}


def lab_gate() -> Gate:
    expires = datetime.now(timezone.utc) + timedelta(hours=1)
    return Gate([Authorization("http", "127.0.0.1", LAB_PORT, "me", "my own lab", expires)])


def run(job: dict, endpoints: list[dict]) -> None:
    gate = job["gate"]
    if gate.stopped.is_set():
        return
    job["status"] = "running"
    base = f"http://127.0.0.1:{LAB_PORT}"
    try:
        paths = [e["path"] for e in endpoints if e["method"] == "GET" and "{" not in e["path"]]
        job["results"] = {
            "authentication": check_auth(gate, base, endpoints),
            "responses": check_responses(gate, base, paths),
        }
        job["status"] = "stopped" if gate.stopped.is_set() else "finished"
    except Exception as exc:  # a worker error must not leave the job "running"
        job["status"], job["error"] = "failed", type(exc).__name__


def view(job_id: str) -> dict:
    if job_id not in jobs:
        raise HTTPException(404, "No such job")
    return {"id": job_id} | {k: v for k, v in jobs[job_id].items() if k != "gate"}


@router.post("", status_code=202)
def start(file: UploadFile):
    if len(jobs) >= MAX_JOBS:
        raise HTTPException(429, "Too many jobs. Restart the app to clear them.")
    try:
        endpoints = scan(load_spec(file.file.read(2 * 1024 * 1024 + 1)))["endpoints"]
    except SpecError as exc:
        raise HTTPException(400, str(exc)) from exc
    job_id = uuid.uuid4().hex
    jobs[job_id] = {"status": "queued", "gate": lab_gate()}
    pool.submit(run, jobs[job_id], endpoints)
    return view(job_id)


@router.get("/{job_id}")
def status(job_id: str):
    return view(job_id)


@router.post("/{job_id}/stop")
def stop(job_id: str):
    view(job_id)
    job = jobs[job_id]
    job["gate"].stop()
    if job["status"] == "queued":
        job["status"] = "stopped"
    return view(job_id)
