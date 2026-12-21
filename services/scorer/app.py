import os
from contextlib import asynccontextmanager

import joblib
import numpy as np
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from features import score_records

STATE: dict = {"bundle": None, "budget": os.environ.get("SCORER_BUDGET", "0.05")}


@asynccontextmanager
async def lifespan(_: FastAPI):
    path = os.environ.get("SCORER_MODEL_PATH")
    if path and os.path.exists(path):
        # pickle: only load artifacts you built yourself (see models/model_meta.json for the SHA-256)
        STATE["bundle"] = joblib.load(path)
    yield


app = FastAPI(title="scorer", lifespan=lifespan)


class ScoreRequest(BaseModel):
    description: str = Field(min_length=1, max_length=20_000)
    cvss_vector: str | None = Field(default=None, max_length=200)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cwes: list[str] = Field(default_factory=list, max_length=50)


class ScoreResponse(BaseModel):
    score: float
    percentile: float  # share (0-100) of reference CVEs with a lower score
    flag: bool         # True = send to triage, False = dismissed
    budget: float
    model_version: str


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/readyz")
def readyz():
    if STATE["bundle"] is None:
        raise HTTPException(status_code=503, detail="model not loaded")
    return {"status": "ready"}


@app.post("/score", response_model=ScoreResponse)
def score(req: ScoreRequest):
    bundle = STATE["bundle"]
    if bundle is None:
        raise HTTPException(status_code=503, detail="model not loaded")
    cutoff = bundle["cutoffs"].get(STATE["budget"])
    if cutoff is None:
        raise HTTPException(status_code=500, detail="configured budget has no cutoff")
    s = float(score_records(bundle, [(req.description, req.cvss_vector, req.cvss_score, req.cwes)])[0])
    q = np.asarray(bundle["ref_quantiles"])
    pct = float(np.clip(np.searchsorted(q, s, side="right") / (len(q) - 1) * 100, 0, 100))
    return ScoreResponse(score=s, percentile=pct, flag=s >= cutoff, budget=float(STATE["budget"]),
                         model_version=bundle["meta"]["version"])import sys
