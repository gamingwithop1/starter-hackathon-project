from fastapi import FastAPI
from pydantic import BaseModel
import httpx

app = FastAPI()
class GenerateRequest(BaseModel):
    prompt: str

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "inferguard"}

@app.post("/v1/generate")
def generate(req: GenerateRequest):
    payload = {
        "model": "gemma3:1b",
        "prompt": req.prompt,
        "stream": False,
    }
    res  = httpx.post("http://127.0.0.1:11434/api/generate", json=payload, timeout=60.0)
    data = res.json()
    return {"response": data.get("response", "")}

