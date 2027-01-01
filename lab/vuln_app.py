"""Deliberately vulnerable practice app. Run on 127.0.0.1 only."""

from fastapi import FastAPI, HTTPException

app = FastAPI()


@app.get("/profile")
def profile():
    raise HTTPException(401, "Login required")


@app.get("/invoices")
def invoices():  # the bug: no login check
    return [{"id": 1, "customer": "Fictional Customer", "amount": 100}]
