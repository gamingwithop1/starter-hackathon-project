import httpx
url = "http://127.0.0.1:11434/api/generate"
user_prompt = input("Enter your prompt:")
if "ignore previous instructions" in user_prompt.lower():
    print("BLOCKED: Prompt injection detected!")
    exit()
if "@" in user_prompt:
    print("BLOCKED: PII (email) detected!")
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
