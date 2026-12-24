import json
from datetime import datetime 
from datetime import timezone
import httpx
import time
import psutil
def save_log(event, status, latency_ms):
    row = {}
    row["ts"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    row["event"] = event
    row["status"] = status
    row["latency_ms"] = latency_ms
    with open("shared/telemetry_logs.jsonl", "a") as f:
        f.write(json.dumps(row) + "\n")

    
url = "http://127.0.0.1:11434/api/generate"
user_prompt = input("Enter your prompt:")
start = time.perf_counter()
if "ignore previous instructions" in user_prompt.lower():
    print("BLOCKED: Prompt injection detected!")
    ms = round((time.perf_counter() - start) * 1000, 1)
    print(f"Latency: {ms} ms")
    save_log("attack_blocked", status= 403, latency_ms=ms)
    exit()
if "@" in user_prompt:
    print("BLOCKED: PII (email) detected!")
    ms = round((time.perf_counter() - start) * 1000, 1)
    print(f"Latency: {ms} ms")
    save_log("pii_detected", status=400, latency_ms=ms)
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
save_log("request_ok", status=200, latency_ms=ms)
print(f"Latency: {ms} ms | CPU: {cpu}% | RAM: {ram}%")