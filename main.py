"""API server for Agent Sandbox governance layer."""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List, Optional
from agent_sandbox import Sandbox, Policy, ExecutionResult

app = FastAPI(title="Agent Sandbox Governance", version="0.1.0")

# In-memory store for demo
sandboxes: dict[str, Sandbox] = {}


class RunRequest(BaseModel):
    command: str
    policy_name: str = "default"


class PolicyCreate(BaseModel):
    name: str
    version: str = "1.0"
    denied_commands: List[str] = []
    allowed_commands: List[str] = []
    max_execution_time: int = 300
    max_memory_mb: int = 256


@app.post("/api/v1/sandbox/run")
def run_in_sandbox(req: RunRequest):
    policy = Policy(name=req.policy_name, denied_commands=["rm -rf", "curl", "wget"])
    sandbox = Sandbox(policy)
    sandboxes[sandbox.session_id] = sandbox
    result = sandbox.run(req.command)
    return {
        "session_id": result.session_id,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "exit_code": result.exit_code,
        "allowed": result.allowed,
        "violations": result.violations
    }


@app.get("/api/v1/audits")
def list_audits(session_id: Optional[str] = None):
    if session_id and session_id in sandboxes:
        return {"audits": sandboxes[session_id].export_audit_json()}
    return {"sessions": list(sandboxes.keys())}


@app.get("/api/v1/policies")
def list_policies():
    return {"policies": ["default", "read-only", "ci-cd-safe"]}


@app.post("/api/v1/policies")
def create_policy(policy: PolicyCreate):
    return {"status": "created", "name": policy.name}


@app.get("/api/v1/sandbox/status/{session_id}")
def sandbox_status(session_id: str):
    if session_id not in sandboxes:
        raise HTTPException(404, "Session not found")
    return {
        "session_id": session_id,
        "events_count": len(sandboxes[session_id].get_audit_log())
    }
