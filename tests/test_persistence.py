import uuid
from datetime import datetime, timezone

import pytest

from schemas.evidence import EvidenceType, SecurityEvidence
from schemas.models import Case, EvidenceRow
from tools.db import get_session
from tools.persistence import (
    existing_evidence_ids,
    load_case_evidence,
    save_case_evidence,
    sha256_file,
)


@pytest.fixture
def cid():
    c = f"test_{uuid.uuid4().hex[:8]}"
    yield c
    with get_session() as s:
        s.query(EvidenceRow).filter_by(case_id=c).delete()
        s.query(Case).filter_by(case_id=c).delete()


def make(cid, n):
    return [
        SecurityEvidence(
            case_id=cid,
            evidence_type=EvidenceType.CONNECTION,
            timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),  # same ts: order test
            summary=f"TCP connection #{i}",
            raw_data={"uid": f"C{i}", "src_ip": "10.0.0.1", "nested": {"n": i}},
        )
        for i in range(n)
    ]


def test_roundtrip_preserves_ids_order_and_payload(cid):
    ev = make(cid, 25)
    assert save_case_evidence(cid, "a" * 64, ev) == 25
    got = load_case_evidence(cid)
    assert [e.evidence_id for e in got] == [e.evidence_id for e in ev]
    assert [e.model_dump() for e in got] == [e.model_dump() for e in ev]


def test_resave_replaces_evidence(cid):
    first = make(cid, 5)
    save_case_evidence(cid, "a" * 64, first)
    second = make(cid, 3)
    save_case_evidence(cid, "b" * 64, second)
    got = load_case_evidence(cid)
    assert len(got) == 3
    assert {e.evidence_id for e in got}.isdisjoint({e.evidence_id for e in first})
    with get_session() as s:
        assert s.get(Case, cid).pcap_sha256 == "b" * 64


def test_unknown_case_returns_empty():
    assert load_case_evidence("test_does_not_exist") == []


def test_existing_evidence_ids_flags_fake_citations(cid):
    ev = make(cid, 4)
    save_case_evidence(cid, "a" * 64, ev)
    real = [ev[0].evidence_id, ev[3].evidence_id]
    found = existing_evidence_ids(cid, real + ["not-a-real-id"])
    assert found == set(real)
    assert existing_evidence_ids(cid, []) == set()


def test_large_batch_over_chunk_size(cid):
    save_case_evidence(cid, "a" * 64, make(cid, 5200))
    assert len(load_case_evidence(cid)) == 5200


def test_sha256_file_is_deterministic(tmp_path):
    p = tmp_path / "x.pcap"
    p.write_bytes(b"hello")
    assert sha256_file(str(p)) == sha256_file(str(p))
    assert sha256_file(str(p)) == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )