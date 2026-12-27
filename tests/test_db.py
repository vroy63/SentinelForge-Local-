import uuid
from datetime import datetime

import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from tools.db import Base, engine, get_session, init_db
from schemas.models import Case, ConnRecord, DnsRecord, HttpRecord, AlertRecord

EXPECTED_TABLES = {"cases", "conn_log", "dns_log", "http_log", "alerts"}


@pytest.fixture(scope="module", autouse=True)
def _ensure_tables():
    init_db()


@pytest.fixture
def case_id():
    cid = f"test_{uuid.uuid4().hex[:8]}"
    yield cid
    with get_session() as s:
        for model in (ConnRecord, DnsRecord, HttpRecord, AlertRecord):
            s.query(model).filter_by(case_id=cid).delete()
        s.query(Case).filter_by(case_id=cid).delete()


def make_case(s, cid):
    s.add(Case(case_id=cid, pcap_sha256="a" * 64, dataset_label="PortScan"))
    s.flush()


def test_connection():
    with engine.connect() as conn:
        assert conn.execute(text("SELECT 1")).scalar() == 1


def test_all_tables_exist():
    assert EXPECTED_TABLES <= set(inspect(engine).get_table_names())


def test_models_registered_with_base():
    assert EXPECTED_TABLES <= set(Base.metadata.tables)


def test_init_db_is_idempotent():
    init_db()
    init_db()


@pytest.mark.parametrize("table,index", [
    ("conn_log", "ix_conn_ts"),
    ("conn_log", "ix_conn_src_ip"),
    ("conn_log", "ix_conn_dst_ip"),
    ("conn_log", "ix_conn_case_id"),
    ("dns_log", "ix_dns_ts"),
    ("dns_log", "ix_dns_src_ip"),
    ("http_log", "ix_http_ts"),
    ("alerts", "ix_alerts_ts"),
])
def test_indexes_exist(table, index):
    names = {i["name"] for i in inspect(engine).get_indexes(table)}
    assert index in names


def test_conn_record_roundtrip_and_evidence_id(case_id):
    ts = datetime(2017, 7, 7, 12, 0, 0)
    with get_session() as s:
        make_case(s, case_id)
        rec = ConnRecord(
            case_id=case_id, uid="CabC123", ts=ts,
            src_ip="192.168.10.5", src_port=51000,
            dst_ip="192.168.10.50", dst_port=80, proto="tcp",
            duration=1.5, orig_bytes=120, resp_bytes=900, conn_state="SF",
        )
        s.add(rec)
        s.flush()
        assert rec.evidence_id.startswith("ev_")
        assert len(rec.evidence_id) == len("ev_") + 12
        eid = rec.evidence_id

    with get_session() as s:
        got = s.get(ConnRecord, eid)
        assert got.src_ip == "192.168.10.5"
        assert got.dst_port == 80
        assert got.ts == ts
        assert got.case.case_id == case_id


def test_evidence_ids_are_unique(case_id):
    with get_session() as s:
        make_case(s, case_id)
        recs = [
            ConnRecord(case_id=case_id, uid=f"U{i}", ts=datetime(2017, 7, 7),
                       src_ip="1.1.1.1", src_port=1000 + i,
                       dst_ip="2.2.2.2", dst_port=80, proto="tcp")
            for i in range(50)
        ]
        s.add_all(recs)
        s.flush()
        assert len({r.evidence_id for r in recs}) == 50


def test_dns_answers_json_roundtrip(case_id):
    answers = ["93.184.216.34", "93.184.216.35"]
    with get_session() as s:
        make_case(s, case_id)
        rec = DnsRecord(case_id=case_id, ts=datetime(2017, 7, 7),
                        src_ip="192.168.10.5", query="example.com",
                        qtype="A", answers=answers)
        s.add(rec)
        s.flush()
        eid = rec.evidence_id

    with get_session() as s:
        assert s.get(DnsRecord, eid).answers == answers


def test_http_and_alert_records_insert(case_id):
    with get_session() as s:
        make_case(s, case_id)
        h = HttpRecord(case_id=case_id, ts=datetime(2017, 7, 7),
                       src_ip="1.1.1.1", dst_ip="2.2.2.2",
                       method="GET", host="example.com", uri="/", status_code=200)
        a = AlertRecord(case_id=case_id, ts=datetime(2017, 7, 7),
                        signature="ET SCAN test", severity="high")
        s.add_all([h, a])
        s.flush()
        assert h.evidence_id.startswith("ev_")
        assert a.evidence_id.startswith("ev_")


def test_foreign_key_enforced():
    with pytest.raises(IntegrityError):
        with get_session() as s:
            s.add(ConnRecord(case_id="no_such_case", uid="X", ts=datetime(2017, 7, 7),
                             src_ip="1.1.1.1", src_port=1,
                             dst_ip="2.2.2.2", dst_port=2, proto="tcp"))


def test_not_null_enforced(case_id):
    with pytest.raises(IntegrityError):
        with get_session() as s:
            make_case(s, case_id)
            s.add(ConnRecord(case_id=case_id, uid="X", ts=datetime(2017, 7, 7),
                             src_ip=None, src_port=1,
                             dst_ip="2.2.2.2", dst_port=2, proto="tcp"))


def test_session_rolls_back_on_error(case_id):
    with pytest.raises(RuntimeError):
        with get_session() as s:
            make_case(s, case_id)
            raise RuntimeError("boom")

    with get_session() as s:
        assert s.get(Case, case_id) is None


def test_session_commits_on_success(case_id):
    with get_session() as s:
        make_case(s, case_id)
    with get_session() as s:
        assert s.get(Case, case_id) is not None
