"""Write-through persistence for case evidence (Postgres)."""
import hashlib

from sqlalchemy import insert

from schemas.evidence import EvidenceType, SecurityEvidence
from schemas.models import Case, EvidenceRow
from tools.db import get_session

_CHUNK = 5000


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def save_case_evidence(
    case_id: str, pcap_sha256: str, evidence: list[SecurityEvidence]
) -> int:
    """Upsert the case, replace its evidence rows, return rows written.

    Replacing (not appending) mirrors the in-memory behaviour: re-running
    /investigate swaps the whole list, so old evidence_ids stop existing.
    """
    rows = [
        {
            "evidence_id": e.evidence_id,
            "case_id": case_id,
            "evidence_type": e.evidence_type.value,
            "timestamp": e.timestamp,
            "summary": e.summary,
            "raw_data": e.raw_data,
        }
        for e in evidence
    ]
    with get_session() as s:
        case = s.get(Case, case_id)
        if case is None:
            s.add(Case(case_id=case_id, pcap_sha256=pcap_sha256))
        else:
            case.pcap_sha256 = pcap_sha256
        s.flush()

        s.query(EvidenceRow).filter_by(case_id=case_id).delete()
        for i in range(0, len(rows), _CHUNK):
            s.execute(insert(EvidenceRow), rows[i : i + _CHUNK])
    return len(rows)


def load_case_evidence(case_id: str) -> list[SecurityEvidence]:
    """Return the case's evidence in original insertion order."""
    with get_session() as s:
        rows = (
            s.query(EvidenceRow)
            .filter_by(case_id=case_id)
            .order_by(EvidenceRow.seq)
            .all()
        )
        return [
            SecurityEvidence(
                evidence_id=r.evidence_id,
                case_id=r.case_id,
                evidence_type=EvidenceType(r.evidence_type),
                timestamp=r.timestamp,
                summary=r.summary,
                raw_data=r.raw_data,
            )
            for r in rows
        ]


def existing_evidence_ids(case_id: str, ids: list[str]) -> set[str]:
    """Which of these cited IDs really exist for this case? (citation check)"""
    if not ids:
        return set()
    with get_session() as s:
        found = (
            s.query(EvidenceRow.evidence_id)
            .filter(EvidenceRow.case_id == case_id, EvidenceRow.evidence_id.in_(ids))
            .all()
        )
        return {f[0] for f in found}

