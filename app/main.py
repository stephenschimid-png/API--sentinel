from fastapi import FastAPI, HTTPException, UploadFile

from app.analyzers.findings import scan_with_findings
from app.jobs import router as jobs_router
from app.scanner import MAX_SPEC_BYTES, SpecError, load_spec

app = FastAPI(title="API Sentinel")


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/scan")
def scan_file(file: UploadFile):
    try:
        return scan_with_findings(load_spec(file.file.read(MAX_SPEC_BYTES + 1)))
    except SpecError as exc:
        raise HTTPException(400, str(exc)) from exc


app.include_router(jobs_router)
