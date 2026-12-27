"""
SQLAlchemy ORM models mirroring schemas/evidence.py (Pydantic contracts).
"""
import uuid
from datetime import datetime

from sqlalchemy import Column, String, Integer, Float, DateTime, Index, ForeignKey, JSON
from sqlalchemy.orm import relationship

from tools.db import Base


def gen_evidence_id() -> str:
    return f"ev_{uuid.uuid4().hex[:12]}"


class Case(Base):
    __tablename__ = "cases"

    case_id = Column(String, primary_key=True)
    pcap_sha256 = Column(String, nullable=False)
    dataset_label = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    conn_records = relationship("ConnRecord", back_populates="case")
    dns_records = relationship("DnsRecord", back_populates="case")


class ConnRecord(Base):
    __tablename__ = "conn_log"

    evidence_id = Column(String, primary_key=True, default=gen_evidence_id)
    case_id = Column(String, ForeignKey("cases.case_id"), nullable=False)
    uid = Column(String, nullable=False)
    ts = Column(DateTime, nullable=False)
    src_ip = Column(String, nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_ip = Column(String, nullable=False)
    dst_port = Column(Integer, nullable=False)
    proto = Column(String, nullable=False)
    duration = Column(Float, nullable=True)
    orig_bytes = Column(Integer, nullable=True)
    resp_bytes = Column(Integer, nullable=True)
    conn_state = Column(String, nullable=True)

    case = relationship("Case", back_populates="conn_records")

    __table_args__ = (
        Index("ix_conn_ts", "ts"),
        Index("ix_conn_src_ip", "src_ip"),
        Index("ix_conn_dst_ip", "dst_ip"),
        Index("ix_conn_case_id", "case_id"),
    )


class DnsRecord(Base):
    __tablename__ = "dns_log"

    evidence_id = Column(String, primary_key=True, default=gen_evidence_id)
    case_id = Column(String, ForeignKey("cases.case_id"), nullable=False)
    ts = Column(DateTime, nullable=False)
    src_ip = Column(String, nullable=False)
    query = Column(String, nullable=False)
    qtype = Column(String, nullable=True)
    answers = Column(JSON, nullable=True)

    case = relationship("Case", back_populates="dns_records")

    __table_args__ = (
        Index("ix_dns_ts", "ts"),
        Index("ix_dns_src_ip", "src_ip"),
        Index("ix_dns_case_id", "case_id"),
    )


class HttpRecord(Base):
    __tablename__ = "http_log"

    evidence_id = Column(String, primary_key=True, default=gen_evidence_id)
    case_id = Column(String, ForeignKey("cases.case_id"), nullable=False)
    ts = Column(DateTime, nullable=False)
    src_ip = Column(String, nullable=False)
    dst_ip = Column(String, nullable=False)
    method = Column(String, nullable=True)
    host = Column(String, nullable=True)
    uri = Column(String, nullable=True)
    status_code = Column(Integer, nullable=True)
    user_agent = Column(String, nullable=True)

    __table_args__ = (
        Index("ix_http_ts", "ts"),
        Index("ix_http_src_ip", "src_ip"),
        Index("ix_http_case_id", "case_id"),
    )


class AlertRecord(Base):
    __tablename__ = "alerts"

    evidence_id = Column(String, primary_key=True, default=gen_evidence_id)
    case_id = Column(String, ForeignKey("cases.case_id"), nullable=False)
    ts = Column(DateTime, nullable=False)
    signature = Column(String, nullable=True)
    severity = Column(String, nullable=True)

    __table_args__ = (
        Index("ix_alerts_ts", "ts"),
        Index("ix_alerts_case_id", "case_id"),
    )


# --- Generic evidence store: mirrors schemas.evidence.SecurityEvidence ---------
from sqlalchemy import BigInteger, Identity, Text  # noqa: E402
from sqlalchemy.dialects.postgresql import JSONB  # noqa: E402


class EvidenceRow(Base):
    __tablename__ = "evidence"

    evidence_id = Column(String, primary_key=True)  # SecurityEvidence.evidence_id (uuid)
    seq = Column(BigInteger, Identity(), nullable=False)  # preserves insertion order
    case_id = Column(String, ForeignKey("cases.case_id"), nullable=False)
    evidence_type = Column(String, nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False)
    summary = Column(Text, nullable=False)
    raw_data = Column(JSONB, nullable=False, default=dict)

    __table_args__ = (
        Index("ix_evidence_case_seq", "case_id", "seq"),
        Index("ix_evidence_case_ts", "case_id", "timestamp"),
        Index("ix_evidence_type", "evidence_type"),
    )
