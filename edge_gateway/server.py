from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
import httpx, time, uuid, json, os, psutil
from typing import Optional
from collections import defaultdict
from datetime import datetime, timezone

logpath = "shared/telemetry_logs.jsonl"
API_key = os.getenv("INFERGUARD_API_KEY", "dev-key")
MaxRequests = 5
WindowSeconds = 60
timestampdict = defaultdict(list)

app = FastAPI()
class GenerateRequest(BaseModel):
    prompt: str

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "inferguard"}

@app.post("/v1/generate")
def generate(req: GenerateRequest, x_api_key: Optional[str] = Header(default=None)):
    if x_api_key != API_key:
        raise HTTPException(status_code=401, detail="Invalid API key")
    payload = {
        "model": "gemma3:1b",
        "prompt": req.prompt,
        "stream": False,
    }
    res  = httpx.post("http://127.0.0.1:11434/api/generate", json=payload, timeout=60.0)
    data = res.json()
    return {"response": data.get("response", "")}
