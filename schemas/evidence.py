from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class ConnRecord(BaseModel):
    """Typed representation of one Zeek conn.log entry."""
    evidence_id: str          # Zeek's uid, used for citation/traceability
    ts: datetime
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    proto: str
    conn_state: str | None = None
    duration: float | None = None
    orig_bytes: int | None = None
    resp_bytes: int | None = None


class EvidenceType(str, Enum):
    CONNECTION = "connection"
    DNS = "dns"
    HTTP = "http"
    TLS = "tls"
    SSH = "ssh"
    ALERT = "alert"


class SecurityEvidence(BaseModel):
    """Generic, citable wrapper around one piece of evidence tied to a case."""
    evidence_id: str = Field(default_factory=lambda: str(uuid4()))
    case_id: str
    evidence_type: EvidenceType
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    summary: str
    raw_data: dict[str, Any] = Field(default_factory=dict)
