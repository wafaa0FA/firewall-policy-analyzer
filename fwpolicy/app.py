"""FastAPI app: load a policy, list findings, and answer what-if questions with first-match evaluation.

The policy is held in memory. Uploads are size-capped and validated; nothing is applied to any real firewall.
"""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .analysis import analyse
from .rules import Packet, PolicyError, evaluate, parse

STATIC = Path(__file__).parent / "static"
MAX_BYTES = 512 * 1024


class CheckRequest(BaseModel):
    proto: str = Field(..., max_length=8)
    src: str = Field(..., max_length=45)
    dst: str = Field(..., max_length=45)
    dport: int | None = Field(None, ge=1, le=65535)


class State:
    def __init__(self) -> None:
        self.rules = []
        self.name = ""


def create_app(rules_data: dict | None = None) -> FastAPI:
    state = State()
    if rules_data is not None:
        state.rules = parse(rules_data)
        state.name = str(rules_data.get("name", ""))[:120]
    app = FastAPI(title="Firewall Policy Analyser", version=__version__)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return (STATIC / "index.html").read_text(encoding="utf-8")

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.get("/api/policy")
    def get_policy() -> dict:
        return {"name": state.name, "rules": [
            {"id": r.id, "action": r.action, "proto": r.proto, "src": r.src, "dst": r.dst,
             "dport": r.dport, "enabled": r.enabled, "comment": r.comment} for r in state.rules]}

    @app.post("/api/policy/import")
    async def import_policy(request: Request) -> dict:
        raw = await request.body()
        if len(raw) > MAX_BYTES:
            raise HTTPException(413, "policy file too large (512 KB limit)")
        try:
            data = json.loads(raw.decode("utf-8"))
            rules = parse(data)
        except (ValueError, TypeError) as exc:
            raise HTTPException(400, str(exc))
        state.rules = rules
        state.name = str(data.get("name", ""))[:120]
        return {"imported_rules": len(rules)}

    @app.get("/api/analysis")
    def get_analysis() -> dict:
        return analyse(state.rules)

    @app.post("/api/check")
    def check(body: CheckRequest) -> dict:
        if body.proto not in ("tcp", "udp", "icmp"):
            raise HTTPException(400, "proto must be tcp, udp or icmp")
        try:
            result = evaluate(state.rules, Packet(body.proto, body.src, body.dst, body.dport))
        except PolicyError as exc:
            raise HTTPException(400, str(exc))
        return result

    @app.get("/api/export", response_class=JSONResponse)
    def export() -> JSONResponse:
        return JSONResponse({"name": state.name, "rules": get_policy()["rules"]},
                            headers={"Content-Disposition": 'attachment; filename="policy.json"'})

    @app.get("/api/sample", response_class=JSONResponse)
    def sample() -> JSONResponse:
        path = Path(__file__).resolve().parents[1] / "samples" / "policy_example.json"
        return JSONResponse(json.loads(path.read_text(encoding="utf-8")))

    return app
