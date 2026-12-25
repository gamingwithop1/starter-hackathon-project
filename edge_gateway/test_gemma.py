import uuid
import json
from datetime import datetime 
from datetime import timezone
import httpx
import time
import psutil
def save_log(event, status, latency_ms,rule=None, prompt_chars=0, tokens_out=0, detail=""):
    cpu = psutil.cpu_percent(interval=0.1)
    ram = psutil.virtual_memory().percent
    system_info = {}
    system_info["event"] = "system_metrics"
    system_info["status"] = status
    system_info["cpu_pct"] = cpu 
    system_info["ram_pct"] = ram 
    system_info["upstream_up"] = True
    system_info["ts"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    system_info["event_id"] = str(uuid.uuid4())
    row = {}
    row["ts"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    row["event"] = event
    row["status"] = status
    row["latency_ms"] = latency_ms
    row["rule"] = rule
    row["prompt_chars"] = prompt_chars
    row["tokens_out"] = tokens_out
    row["detail"] = detail
    row["cpu_pct"] = cpu
    row["ram_pct"] = ram
    row["upstream_up"] = True
    row["event_id"] = str(uuid.uuid4())
    row["client"] = "gemma_client"
    row["path"] = "/v1/generate"
    row["model"] = "gemma3;1b"
    with open("shared/telemetry_logs.jsonl", "a") as f:
        f.write(json.dumps(system_info) + "\n")
        f.write(json.dumps(row) + "\n")

url = "http://127.0.0.1:11434/api/generate"
user_prompt = input("Enter your prompt:")
start = time.perf_counter()
if "ignore previous instructions" in user_prompt.lower():
    print("BLOCKED: Prompt injection detected!")
    rule ="prompt_injection"
    ms = round((time.perf_counter() - start) * 1000, 1)
    print(f"Latency: {ms} ms")
    save_log("attack_blocked", status= 403, latency_ms=ms, rule=rule)
    exit()
if "@" in user_prompt:
    print("BLOCKED: PII (email) detected!")
    ms = round((time.perf_counter() - start) * 1000, 1)
    print(f"Latency: {ms} ms")
    rule = "pii_email"
    save_log("attack_blocked", status=403, latency_ms=ms, rule=rule)
    exit()
payload = {
    "model": "gemma3:1b",
    "prompt": user_prompt,
    "stream": False,
}
response = httpx.post(url, json=payload, timeout=60.0)
data = response.json()
print("Gemma says:", data["response"])
print("Input tokens: ", data["prompt_eval_count"])
ms = round((time.perf_counter() - start) * 1000, 1)
cpu = psutil.cpu_percent(interval=0.1)
ram = psutil.virtual_memory().percent
save_log("request_ok", status=200, latency_ms=ms, prompt_chars=len(user_prompt), tokens_out=data["prompt_eval_count"])
print(f"Latency: {ms} ms | CPU: {cpu}% | RAM: {ram}%")