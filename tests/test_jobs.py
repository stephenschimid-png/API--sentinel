import time

import httpx
import pytest
from fastapi.testclient import TestClient

from app import jobs
from app.main import app

client = TestClient(app)
SPEC = b"openapi: 3.0.3\nsecurity: [{k: []}]\npaths: {/x: {get: {}}}"


@pytest.fixture(autouse=True)
def fake_lab(monkeypatch, tmp_path):
    real = jobs.lab_gate

    def gate():
        fake = real()
        fake.transport = httpx.MockTransport(lambda r: httpx.Response(200, text="data"))
        fake.audit_file, fake.stop_file = tmp_path / "audit.log", tmp_path / "STOP"
        fake.min_interval = 0
        return fake

    monkeypatch.setattr(jobs, "lab_gate", gate)
    jobs.jobs.clear()


def start(spec=SPEC):
    return client.post("/jobs", files={"file": ("s.yaml", spec)})


def test_job_runs_to_completion():
    job_id = start().json()["id"]
    for _ in range(100):
        job = client.get(f"/jobs/{job_id}").json()
        if job["status"] == "finished":
            break
        time.sleep(0.05)
    assert job["status"] == "finished"
    assert len(job["results"]["authentication"]["findings"]) == 1


def test_bad_file_and_unknown_job():
    assert start(b"hello").status_code == 400
    assert client.get("/jobs/nope").status_code == 404


def test_stopped_job_sends_nothing():
    gate = jobs.lab_gate()
    job = {"status": "queued", "gate": gate}
    gate.stop()
    jobs.run(job, [])
    assert gate.sent == 0 and "results" not in job
