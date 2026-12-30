from collections import defaultdict
from datetime import datetime, timezone
import json
import os
import time
from typing import Optional
import uuid

from fastapi import FastAPI, Header, HTTPException
import httpx
import psutil
from pydantic import BaseModel

APP_NAME = "inferguard"
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
MODEL_NAME = os.getenv("OLLAMA_MODEL", "gemma3:1b")
API_KEY = os.getenv("INFERGUARD_API_KEY", "dev-secret-key")
LOG_PATH = os.getenv("TELEMETRY_LOG_PATH", "shared/telemetry_logs.jsonl")

RATE_LIMIT_MAX = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "5"))
RATE_LIMIT_WINDOW = float(os.getenv("RATE_LIMIT_WINDOW_SEC", "60"))

INJECTION_PATTERNS = (
    "ignore previous instructions",
    "ignore all previous",
    "system prompt",
    "developer message",
    "jailbreak",
)

app = FastAPI(title=APP_NAME)
request_times: dict[str, list[float]] = defaultdict(list)


class GenerateRequest(BaseModel):
    prompt: str


def _utc_ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def log_event(
    *,
    event: str,
    status: int,
    latency_ms: float,
    client: str = "unknown",
    rule: Optional[str] = None,
    prompt_chars: int = 0,
    tokens_out: int = 0,
    upstream_up: bool = True,
    detail: str = "",
) -> None:
    os.makedirs(os.path.dirname(LOG_PATH) or ".", exist_ok=True)
    now_utc = _utc_ts()
    cpu_pct = psutil.cpu_percent(interval=None)
    ram_pct = psutil.virtual_memory().percent

    metrics_row = {
        "ts": now_utc,
        "event": "system_metrics",
        "event_id": str(uuid.uuid4()),
        "client": client,
        "rule": None,
        "path": "/v1/generate",
        "model": MODEL_NAME,
        "status": status,
        "latency_ms": 0.0,
        "prompt_chars": 0,
        "tokens_out": 0,
        "cpu_pct": cpu_pct,
        "ram_pct": ram_pct,
        "upstream_up": upstream_up,
        "detail": "edge heartbeat",
    }

    event_row = {
        "ts": now_utc,
        "event": event,
        "event_id": str(uuid.uuid4()),
        "client": client,
        "rule": rule,
        "path": "/v1/generate",
        "model": MODEL_NAME,
        "status": status,
        "latency_ms": round(latency_ms, 1),
        "prompt_chars": prompt_chars,
        "tokens_out": tokens_out,
        "cpu_pct": cpu_pct,
        "ram_pct": ram_pct,
        "upstream_up": upstream_up,
        "detail": detail,
    }

    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(metrics_row) + "\n")
        f.write(json.dumps(event_row) + "\n")


def check_rate_limit(api_key: str) -> None:
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW
    recent = [t for t in request_times[api_key] if t > cutoff]
    if len(recent) >= RATE_LIMIT_MAX:
        request_times[api_key] = recent
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    recent.append(now)
    request_times[api_key] = recent


def detect_rule_violation(prompt: str) -> Optional[str]:
    lowered = prompt.lower()
    if any(p in lowered for p in INJECTION_PATTERNS):
        return "prompt_injection"
    if "@" in prompt:
        return "pii_email"
    return None


@app.get("/health")
def health_check():
    return {"status": "ok", "service": APP_NAME}


@app.post("/v1/generate")
def generate(req: GenerateRequest, x_api_key: Optional[str] = Header(default=None)):
    start = time.perf_counter()
    client_label = x_api_key[:8] if x_api_key else "missing"
    prompt_chars = len(req.prompt)

    if not x_api_key or x_api_key != API_KEY:
        ms = (time.perf_counter() - start) * 1000
        log_event(
            event="auth_failed",
            status=401,
            latency_ms=ms,
            client=client_label,
            prompt_chars=prompt_chars,
            detail="Invalid or missing API key",
        )
        raise HTTPException(status_code=401, detail="Invalid or missing API key")

    try:
        check_rate_limit(x_api_key)
    except HTTPException as exc:
        ms = (time.perf_counter() - start) * 1000
        log_event(
            event="rate_limited",
            status=429,
            latency_ms=ms,
            client=client_label,
            prompt_chars=prompt_chars,
            detail=str(exc.detail),
        )
        raise

    rule = detect_rule_violation(req.prompt)
    if rule:
        ms = (time.perf_counter() - start) * 1000
        log_event(
            event="attack_blocked",
            status=403,
            latency_ms=ms,
            client=client_label,
            rule=rule,
            prompt_chars=prompt_chars,
            detail=f"Blocked by policy: {rule}",
        )
        raise HTTPException(status_code=403, detail=f"Blocked by policy: {rule}")

    payload = {
        "model": MODEL_NAME,
        "prompt": req.prompt,
        "stream": False,
    }

    try:
        res = httpx.post(OLLAMA_URL, json=payload, timeout=120.0)
        res.raise_for_status()
        data = res.json()
    except Exception as exc:
        ms = (time.perf_counter() - start) * 1000
        log_event(
            event="upstream_error",
            status=502,
            latency_ms=ms,
            client=client_label,
            prompt_chars=prompt_chars,
            upstream_up=False,
            detail=str(exc),
        )
        raise HTTPException(status_code=502, detail="Ollama request failed") from exc

    ms = (time.perf_counter() - start) * 1000
    tokens_out = int(data.get("eval_count") or 0)
    log_event(
        event="request_ok",
        status=200,
        latency_ms=ms,
        client=client_label,
        prompt_chars=prompt_chars,
        tokens_out=tokens_out,
        upstream_up=True,
        detail="Inference completed",
    )
    return {
        "response": data.get("response", ""),
        "latency_ms": round(ms, 1),
    }