import os
from contextlib import contextmanager

from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

load_dotenv()

DB_USER = os.getenv("SF_DB_USER", "sentinelforge_user")

from tools.persistence import save_case_evidence, sha256_file
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from schemas.risk_finding import RiskFinding
from agents.vulnerability_agent import enrich_and_score_multiple

from schemas.detection import DetectionCandidate, ApprovalStatus
from agents.detection_agent import build_and_test_detection_candidate

from schemas.case import InvestigationCase, CaseStatus
from schemas.evidence import SecurityEvidence, EvidenceType
from schemas.hypothesis import Hypothesis
from schemas.report import InvestigationReport
from schemas.threat_graph import ThreatMapping
from tools.zeek_adapter import run_zeek_on_pcap, parse_conn_log
from tools.graph_builder import build_threat_graph, graph_to_dict
from agents.soc_analyst import analyze_evidence
from agents.threat_graph_agent import map_hypotheses_to_attack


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

# In-memory store for now -- replaced by Postgres in a later phase
CASES: dict[str, InvestigationCase] = {}
EVIDENCE: dict[str, list[SecurityEvidence]] = {}
HYPOTHESES: dict[str, list[Hypothesis]] = {}
THREAT_MAPPINGS: dict[str, list[ThreatMapping]] = {}
RISK_FINDINGS: dict[str, list[RiskFinding]] = {}
DETECTION_CANDIDATES: dict[str, DetectionCandidate] = {}


@app.get("/health", response_model=HealthResponse, tags=["System"])
def health() -> HealthResponse:
    return HealthResponse(
        application="SentinelForge",
        status="healthy",
        version=app.version,
        timestamp=datetime.now(timezone.utc),
    )


@app.post("/cases", response_model=InvestigationCase, tags=["Cases"])
def create_case(input_hash: str, dataset_label: str | None = None) -> InvestigationCase:
    case = InvestigationCase(input_hash=input_hash, dataset_label=dataset_label)
    CASES[case.case_id] = case
    EVIDENCE[case.case_id] = []
    HYPOTHESES[case.case_id] = []
    THREAT_MAPPINGS[case.case_id] = []
    RISK_FINDINGS[case.case_id] = []
    return case


@app.get("/cases/{case_id}", response_model=InvestigationCase, tags=["Cases"])
def get_case(case_id: str) -> InvestigationCase:
    case = CASES.get(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@app.get("/cases/{case_id}/evidence", response_model=list[SecurityEvidence], tags=["Evidence"])
def get_case_evidence(case_id: str) -> list[SecurityEvidence]:
    if case_id not in CASES:
        raise HTTPException(status_code=404, detail="Case not found")
    return EVIDENCE[case_id]


@app.post("/cases/{case_id}/investigate", response_model=InvestigationCase, tags=["Cases"])
def investigate_case(case_id: str, pcap_path: str) -> InvestigationCase:
    case = CASES.get(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    if not Path(pcap_path).exists():
        raise HTTPException(status_code=400, detail="PCAP not found at " + pcap_path)
    pcap_path = str(Path(pcap_path).resolve())
    case.status = CaseStatus.EXTRACTING

    try:
        log_dir = run_zeek_on_pcap(pcap_path)
        conn_records = parse_conn_log(log_dir)
    except Exception as exc:
        case.status = CaseStatus.FAILED
        raise HTTPException(status_code=500, detail="Zeek processing failed: " + str(exc))

    evidence_list: list[SecurityEvidence] = []
    for record in conn_records:
        evidence_list.append(
            SecurityEvidence(
                case_id=case_id,
                evidence_type=EvidenceType.CONNECTION,
                timestamp=record.ts,
                summary=(
                    record.proto.upper() + " connection " + record.src_ip + ":" + str(record.src_port) +
                    " -> " + record.dst_ip + ":" + str(record.dst_port) +
                    " (state: " + (record.conn_state or "unknown") + ")"
                ),
                raw_data=record.model_dump(mode="json"),
            )
        )

    EVIDENCE[case_id] = evidence_list
    if os.getenv("SF_PERSIST") == "1":
        try:
            save_case_evidence(case_id, sha256_file(pcap_path), evidence_list)
        except Exception as exc:
            case.status = CaseStatus.FAILED
            raise HTTPException(status_code=500, detail="Persistence failed: " + str(exc))
    case.status = CaseStatus.EXTRACTING
    return case


@app.post("/cases/{case_id}/analyze", response_model=list[Hypothesis], tags=["Analysis"])
def analyze_case(case_id: str) -> list[Hypothesis]:
    case = CASES.get(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    evidence = EVIDENCE.get(case_id, [])
    if not evidence:
        raise HTTPException(status_code=400, detail="No evidence available; run /investigate first")

    hypotheses = analyze_evidence(evidence)
    HYPOTHESES[case_id] = hypotheses
    case.status = CaseStatus.AWAITING_APPROVAL
    return hypotheses


@app.get("/cases/{case_id}/report", response_model=InvestigationReport, tags=["Analysis"])
def get_report(case_id: str) -> InvestigationReport:
    case = CASES.get(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    return InvestigationReport(
        case_id=case_id,
        evidence_count=len(EVIDENCE.get(case_id, [])),
        hypotheses=HYPOTHESES.get(case_id, []),
    )


@app.post("/cases/{case_id}/threat-graph", response_model=list[ThreatMapping], tags=["Threat Graph"])
def build_case_threat_graph(case_id: str) -> list[ThreatMapping]:
    case = CASES.get(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    hypotheses = HYPOTHESES.get(case_id, [])
    if not hypotheses:
        raise HTTPException(status_code=400, detail="No hypotheses available; run /analyze first")

    mappings = map_hypotheses_to_attack(hypotheses)
    THREAT_MAPPINGS[case_id] = mappings
    return mappings


@app.get("/cases/{case_id}/threat-graph/graph", tags=["Threat Graph"])
def get_case_threat_graph_data(case_id: str) -> dict:
    if case_id not in CASES:
        raise HTTPException(status_code=404, detail="Case not found")

    mappings = THREAT_MAPPINGS.get(case_id, [])
    graph = build_threat_graph(mappings)
    return graph_to_dict(graph)

@app.post("/cases/{case_id}/vulnerabilities", response_model=list[RiskFinding], tags=["Vulnerabilities"])
def enrich_case_vulnerabilities(case_id: str, cve_ids: list[str]) -> list[RiskFinding]:
    case = CASES.get(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    if not cve_ids:
        raise HTTPException(status_code=400, detail="At least one cve_id is required")

    try:
        findings = enrich_and_score_multiple(cve_ids)
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Enrichment failed: " + str(exc))

    RISK_FINDINGS[case_id] = findings
    return findings

@app.post("/cases/{case_id}/detection", response_model=DetectionCandidate, tags=["Detection"])
def generate_and_test_detection(case_id: str, dst_port: int = 22, match_count_threshold: int = 5) -> DetectionCandidate:
    case = CASES.get(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    candidate = build_and_test_detection_candidate(
        dst_port=dst_port,
        match_count_threshold=match_count_threshold,
    )
    DETECTION_CANDIDATES[case_id] = candidate
    return candidate


@app.post("/cases/{case_id}/detection/approve", response_model=DetectionCandidate, tags=["Detection"])
def approve_detection(case_id: str, approved: bool) -> DetectionCandidate:
    candidate = DETECTION_CANDIDATES.get(case_id)
    if candidate is None:
        raise HTTPException(status_code=404, detail="No detection candidate found for this case; run /detection first")

    if not candidate.all_fixtures_passed:
        raise HTTPException(
            status_code=400,
            detail="Cannot approve a rule that has not passed all fixture tests (bounded autonomy requirement)",
        )

    candidate.approval_status = ApprovalStatus.APPROVED if approved else ApprovalStatus.REJECTED
    return candidate