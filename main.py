"""FastAPI adapter for the *advisory* Core 0.3 permission query.

The deterministic core lives in permission_query.py and works without FastAPI.
This HTTP adapter requires a Windows-compatible FastAPI/Pydantic environment.
It does not execute tools or grant SQLite execution claims.
"""
from fastapi import FastAPI
from pydantic import BaseModel

from permission_query import check_agent_permission

app = FastAPI(title="AI 360 Security API")


class AgentRequest(BaseModel):
    agent_id: str
    tool_name: str
    resource: str | None = None


@app.post("/check_permission")
def check_permission_endpoint(request: AgentRequest):
    return check_agent_permission(request)
