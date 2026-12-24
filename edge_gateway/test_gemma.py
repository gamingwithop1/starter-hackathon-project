import httpx
import time
import psutil

url = "http://127.0.0.1:11434/api/generate"
user_prompt = input("Enter your prompt:")
start = time.perf_counter()
if "ignore previous instructions" in user_prompt.lower():
    print("BLOCKED: Prompt injection detected!")
    ms = round((time.perf_counter() - start) * 1000, 1)
    print(f"Latency: {ms} ms")
    exit()
if "@" in user_prompt:
    print("BLOCKED: PII (email) detected!")
    ms = round((time.perf_counter() - start) * 1000, 1)
    print(f"Latency: {ms} ms")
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
print(f"Latency: {ms} ms | CPU: {cpu}% | RAM: {ram}%")

