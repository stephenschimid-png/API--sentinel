from fastapi import FastAPI, HTTPException, UploadFile

from app.scanner import MAX_SPEC_BYTES, SpecError, load_spec, scan

app = FastAPI(title="API Sentinel")


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/scan")
def scan_file(file: UploadFile):
    try:
        return scan(load_spec(file.file.read(MAX_SPEC_BYTES + 1)))
    except SpecError as exc:
        raise HTTPException(400, str(exc)) from exc
