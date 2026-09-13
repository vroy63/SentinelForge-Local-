from datetime import datetime, timezone
from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel


class HealthResponse(BaseModel):
    application: str
    status: Literal["healthy"]
    version: str
    timestamp: datetime


app = FastAPI(
    title="SentinelForge API",
    description="Evidence-grounded agentic cyber-defense workbench",
    version="0.1.0",
)


@app.get(
    "/health",
    response_model=HealthResponse,
    tags=["System"],
)
def health() -> HealthResponse:
    return HealthResponse(
        application="SentinelForge",
        status="healthy",
        version=app.version,
        timestamp=datetime.now(timezone.utc),
    )
