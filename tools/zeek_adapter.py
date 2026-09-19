import subprocess
import tempfile
from pathlib import Path
from datetime import datetime, timezone

from schemas.evidence import ConnRecord


def run_zeek_on_pcap(pcap_path: str) -> Path:
    """Runs Zeek against a PCAP in a temp directory and returns the output dir."""
    out_dir = Path(tempfile.mkdtemp(prefix="zeek_out_"))
    subprocess.run(
        ["zeek", "-C", "-r", str(pcap_path)],
        cwd=out_dir,
        check=True,
        capture_output=True,
    )
    return out_dir


def parse_conn_log(log_dir: Path) -> list[ConnRecord]:
    """Parses a Zeek conn.log file into typed ConnRecord objects."""
    conn_log = log_dir / "conn.log"
    if not conn_log.exists():
        return []

    records: list[ConnRecord] = []
    fields: list[str] = []

    with open(conn_log, "r") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#"):
                continue  # skip other header/footer lines

            values = line.split("\t")
            row = dict(zip(fields, values))

            records.append(
                ConnRecord(
                    evidence_id=row.get("uid", ""),
                    ts=_parse_ts(row.get("ts")),
                    src_ip=row.get("id.orig_h", ""),
                    src_port=int(row.get("id.orig_p", 0)),
                    dst_ip=row.get("id.resp_h", ""),
                    dst_port=int(row.get("id.resp_p", 0)),
                    proto=row.get("proto", ""),
                    conn_state=_none_if_dash(row.get("conn_state")),
                    duration=_float_or_none(row.get("duration")),
                    orig_bytes=_int_or_none(row.get("orig_bytes")),
                    resp_bytes=_int_or_none(row.get("resp_bytes")),
                )
            )
    return records


def _parse_ts(raw: str | None):
    if not raw or raw == "-":
        return datetime.now(timezone.utc)
    return datetime.fromtimestamp(float(raw), tz=timezone.utc)


def _none_if_dash(val: str | None):
    return None if val in (None, "-") else val


def _float_or_none(val: str | None):
    return None if val in (None, "-") else float(val)


def _int_or_none(val: str | None):
    return None if val in (None, "-") else int(val)
