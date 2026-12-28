"""SentinelForge - Investigation view (Streamlit).

Runs the full pipeline through the API: hash PCAP -> create case ->
Zeek evidence -> analyst hypotheses -> report, and checks that every
cited evidence_id resolves to a real evidence record.
"""
import hashlib
import time
from pathlib import Path

import httpx
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = ROOT / "evaluation" / "golden_cases"
UPLOADS = ROOT / "data" / "uploads"

st.set_page_config(page_title="SentinelForge", layout="wide")
st.title("SentinelForge - Investigation")

API = st.sidebar.text_input("API URL", "http://localhost:8000")


def call(method: str, path: str, **kwargs):
    r = httpx.request(method, API + path, timeout=600, **kwargs)
    if r.status_code >= 400:
        try:
            detail = r.json().get("detail", r.text)
        except Exception:
            detail = r.text
        raise RuntimeError(f"{method} {path} -> {r.status_code}: {detail}")
    return r.json()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def run_pipeline(pcap: Path, label: str) -> dict:
    steps: list[dict] = []

    def step(name, fn):
        t0 = time.perf_counter()
        out = fn()
        steps.append({"step": name, "seconds": round(time.perf_counter() - t0, 2)})
        return out

    sha = step("hash PCAP", lambda: sha256_file(pcap))
    case = step("create case", lambda: call(
        "POST", "/cases", params={"input_hash": sha, "dataset_label": label}))
    cid = case["case_id"]
    step("Zeek + evidence extraction", lambda: call(
        "POST", f"/cases/{cid}/investigate", params={"pcap_path": str(pcap)}))
    step("analyst hypotheses", lambda: call("POST", f"/cases/{cid}/analyze"))
    evidence = call("GET", f"/cases/{cid}/evidence")
    report = call("GET", f"/cases/{cid}/report")
    case = call("GET", f"/cases/{cid}")
    return {"case": case, "evidence": evidence, "report": report,
            "steps": steps, "sha": sha, "pcap": str(pcap)}


def render_hypothesis(i: int, h: dict, by_id: dict) -> tuple[int, int]:
    """Show one hypothesis; return (citations_total, citations_unresolved)."""
    claim = h.get("claim") or h.get("title") or h.get("description") or f"Hypothesis {i}"
    support = h.get("supporting_evidence_ids") or h.get("evidence_ids") or []
    contra = h.get("contradicting_evidence_ids") or []
    conf = h.get("confidence")

    st.markdown(f"#### {i}. {claim}")
    if isinstance(conf, (int, float)):
        st.progress(min(max(float(conf), 0.0), 1.0), text=f"confidence {conf:.2f}")
        if conf > 0 and not support:
            st.error("Contract violation: confidence > 0 with no supporting evidence.")
    for key in ("uncertainty_reason", "next_action"):
        if h.get(key):
            st.caption(f"{key.replace('_', ' ')}: {h[key]}")

    cited = [(eid, "supports") for eid in support] + [(eid, "contradicts") for eid in contra]
    rows, bad = [], 0
    for eid, role in cited:
        ev = by_id.get(eid)
        if ev is None:
            bad += 1
        rows.append({
            "role": role,
            "evidence_id": eid,
            "resolves": "OK" if ev else "MISSING",
            "summary": ev["summary"] if ev else "",
        })
    if rows:
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    with st.expander("raw hypothesis JSON"):
        st.json(h)
    return len(cited), bad


# ---- input -------------------------------------------------------------------
source = st.radio("PCAP source", ["Golden case", "Upload PCAP"], horizontal=True)
pcap: Path | None = None
label = ""

if source == "Golden case":
    options = sorted(GOLDEN.glob("*/*.pcap")) if GOLDEN.exists() else []
    if not options:
        st.warning(f"No .pcap files found under {GOLDEN}")
    else:
        pcap = st.selectbox("Golden case", options,
                            format_func=lambda p: f"{p.parent.name}/{p.name}")
        label = pcap.parent.name
else:
    up = st.file_uploader("PCAP file", type=["pcap", "pcapng"])
    label = st.text_input("Dataset label (optional)", "")
    if up is not None:
        UPLOADS.mkdir(parents=True, exist_ok=True)
        pcap = UPLOADS / Path(up.name).name
        pcap.write_bytes(up.getbuffer())

if st.button("Run investigation", type="primary", disabled=pcap is None):
    with st.spinner("Running pipeline..."):
        try:
            st.session_state["result"] = run_pipeline(pcap, label)
        except Exception as exc:
            st.session_state.pop("result", None)
            st.error(str(exc))

# ---- output ------------------------------------------------------------------
res = st.session_state.get("result")
if res:
    case, evidence, report = res["case"], res["evidence"], res["report"]
    by_id = {e["evidence_id"]: e for e in evidence}

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Status", case["status"])
    c2.metric("Evidence records", len(evidence))
    c3.metric("Hypotheses", len(report.get("hypotheses", [])))
    c4.metric("Dataset label", case.get("dataset_label") or "-")
    st.caption(f"case_id {case['case_id']}  |  PCAP SHA-256 {res['sha']}")

    tab_report, tab_evidence, tab_audit = st.tabs(["Report", "Evidence", "Audit timeline"])

    with tab_report:
        total = bad = 0
        for i, h in enumerate(report.get("hypotheses", []), 1):
            t, b = render_hypothesis(i, h, by_id)
            total, bad = total + t, bad + b
        if total and not bad:
            st.success(f"All {total} citations resolve to real evidence records.")
        elif bad:
            st.error(f"{bad} of {total} citations do not resolve to evidence in this case.")
        elif not report.get("hypotheses"):
            st.info("No hypotheses were produced.")

    with tab_evidence:
        st.dataframe(
            pd.DataFrame(evidence)[["evidence_id", "timestamp", "evidence_type", "summary"]],
            use_container_width=True, hide_index=True)

    with tab_audit:
        st.dataframe(pd.DataFrame(res["steps"]), use_container_width=True, hide_index=True)