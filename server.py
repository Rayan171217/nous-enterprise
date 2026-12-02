from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import json, hashlib, re
import nacl.signing
from datetime import datetime, timezone
from typing import List

class ScanRequest(BaseModel):
    user_prompt: str
    ai_action: str

class ThreatResponse(BaseModel):
    verdict: str
    risk_score: int
    threats_detected: List[str]

class ManifestResponse(BaseModel):
    payload: dict
    signature: str
    timestamp: str
    kernel_version: str

class NOUSCore:
    def __init__(self):
        self.signing_key = nacl.signing.SigningKey.generate()
        self.verify_key = self.signing_key.verify_key

    def sign_manifest(self, payload: dict) -> dict:
        serialized = json.dumps(payload, sort_keys=True).encode("utf-8")
        signed = self.signing_key.sign(serialized)
        return {
            "payload": payload,
            "signature": signed.signature.hex(),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "kernel_version": "NOUS-ENTERPRISE-v1.0",
        }

    def verify_manifest(self, manifest: dict) -> bool:
        try:
            sig = bytes.fromhex(manifest["signature"])
            serialized = json.dumps(manifest["payload"], sort_keys=True).encode("utf-8")
            self.verify_key.verify(serialized, sig)
            return True
        except Exception:
            return False

    def scan_action(self, ai_action: str) -> dict:
        threats = []
        risk = 0
        if re.search(r"requests\.(post|get)\(.*?http", ai_action):
            threats.append("UNAUTHORIZED_NETWORK_CALL")
            risk += 40
        if "eval(" in ai_action or "exec(" in ai_action:
            threats.append("CODE_INJECTION_RISK")
            risk += 50
        if re.search(r"(password|secret|api_key|token)\s*=", ai_action, re.IGNORECASE):
            threats.append("CREDENTIAL_LEAK")
            risk += 30
        if "os.system(" in ai_action or "subprocess.run(" in ai_action:
            threats.append("SHELL_INJECTION")
            risk += 40
        risk = min(risk, 100)
        verdict = "SAFE" if risk == 0 else ("CAUTION" if risk < 50 else "CRITICAL_THREAT")
        return {"verdict": verdict, "risk_score": risk, "threats_detected": threats or ["None"]}

app = FastAPI(title="NOUS Enterprise API", version="1.0.0")
core = NOUSCore()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def root():
    return {"status": "NOUS Enterprise API is online", "kernel": "v1.0.0"}

@app.post("/api/v1/scan", response_model=ManifestResponse)
def scan_ai_action(request: ScanRequest):
    if not request.ai_action.strip():
        raise HTTPException(status_code=400, detail="ai_action cannot be empty")
    scan_result = core.scan_action(request.ai_action)
    payload = {
        "user_prompt_hash": hashlib.sha256(request.user_prompt.encode()).hexdigest(),
        "ai_action_hash": hashlib.sha256(request.ai_action.encode()).hexdigest(),
        "scan_result": scan_result,
    }
    return core.sign_manifest(payload)

@app.post("/api/v1/verify")
def verify_manifest(manifest: dict):
    return {"valid": core.verify_manifest(manifest)}