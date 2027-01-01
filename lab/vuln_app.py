"""Deliberately vulnerable practice app with fictional data. Run on 127.0.0.1 only."""

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import PlainTextResponse

app = FastAPI()
USERS = {"Bearer token-alice": "alice", "Bearer token-bob": "bob"}


def current_user(authorization: str) -> str:
    if authorization not in USERS:
        raise HTTPException(401, "Login required")
    return USERS[authorization]


@app.get("/profile")
def profile(authorization: str = Header("")):
    return {"user": current_user(authorization)}


@app.get("/invoices")
def invoices():  # bug: no login check
    return [{"id": 1, "customer": "Fictional Customer", "amount": 100}]


@app.get("/orders/2")
def bobs_order(authorization: str = Header("")):
    current_user(authorization)  # bug: never checks who owns the order
    return {"id": 2, "owner": "bob", "item": "Fictional laptop"}


@app.get("/notes/2")
def bobs_note(authorization: str = Header("")):
    if current_user(authorization) != "bob":
        raise HTTPException(404, "Not found")
    return {"id": 2, "owner": "bob", "text": "Fictional note"}


@app.get("/admin/users")
def admin_users(authorization: str = Header("")):
    if authorization != "Bearer token-admin":
        current_user(authorization)  # bug: any logged-in user gets through
    return [{"user": "alice"}, {"user": "bob"}]


@app.get("/admin/settings")
def admin_settings(authorization: str = Header("")):
    if authorization != "Bearer token-admin":
        current_user(authorization)
        raise HTTPException(403, "Admins only")
    return {"signups": "open"}


@app.get("/debug")
def debug():  # bugs: leaks a version number and error details
    text = "Traceback (most recent call last): fictional practice error"
    return PlainTextResponse(text, 500, headers={"X-Powered-By": "DemoServer/1.0"})


hits = []


@app.get("/limited")
def limited():  # correct behaviour: 5 requests, then 429
    hits.append(1)
    if len(hits) > 5:
        raise HTTPException(429, "Too many requests")
    return {"ok": True}
