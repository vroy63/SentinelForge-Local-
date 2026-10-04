from pathlib import Path

from schemas.detection import DetectionCandidate
from schemas.evidence import SecurityEvidence, EvidenceType
from tools.zeek_adapter import run_zeek_on_pcap, parse_conn_log
from tools.sigma_validator import validate_sigma_rule
from tools.sigma_evaluator import evaluate_rule_against_fixture

GOLDEN_CASES_DIR = Path(__file__).resolve().parents[1] / "evaluation" / "golden_cases"

MALICIOUS_FIXTURE_PATH = GOLDEN_CASES_DIR / "brute_force_local" / "brute_force_test.pcap"
BENIGN_FIXTURE_PATH = GOLDEN_CASES_DIR / "benign_local" / "benign_test.pcap"


def _evidence_from_pcap(pcap_path: Path) -> list[SecurityEvidence]:
    """Runs Zeek on a fixture PCAP and converts the result into
    SecurityEvidence records, the same way the /investigate endpoint does."""
    log_dir = run_zeek_on_pcap(str(pcap_path))
    conn_records = parse_conn_log(log_dir)

    evidence_list: list[SecurityEvidence] = []
    for record in conn_records:
        evidence_list.append(
            SecurityEvidence(
                case_id="fixture",
                evidence_type=EvidenceType.CONNECTION,
                timestamp=record.ts,
                summary=f"{record.proto.upper()} connection to port {record.dst_port}",
                raw_data=record.model_dump(mode="json"),
            )
        )
    return evidence_list


def generate_bruteforce_rule(dst_port: int = 22) -> str:
    """Generates a Sigma rule detecting connections to a given port.
    The actual 'brute force' judgment comes from the match-count threshold
    applied at evaluation time, not from this selection criteria alone."""
    return f"""title: Repeated Connection Attempts to Port {dst_port}
id: 8f3b1a2c-1111-4444-9999-abc123def456
status: experimental
description: Detects repeated rapid connection attempts to port {dst_port}, consistent with a brute-force attack
logsource:
    category: network_connection
    product: zeek
detection:
    selection:
        proto: tcp
        dst_port: {dst_port}
    condition: selection
level: medium
"""


def build_and_test_detection_candidate(
    dst_port: int = 22,
    match_count_threshold: int = 5,
) -> DetectionCandidate:
    """Generates a rule, validates it with real pySigma, then tests it
    against both the malicious and benign golden-case fixtures."""
    sigma_yaml = generate_bruteforce_rule(dst_port)

    is_valid, validation_errors = validate_sigma_rule(sigma_yaml)

    fixture_results = []
    if is_valid:
        malicious_evidence = _evidence_from_pcap(MALICIOUS_FIXTURE_PATH)
        benign_evidence = _evidence_from_pcap(BENIGN_FIXTURE_PATH)

        fixture_results.append(
            evaluate_rule_against_fixture(
                sigma_yaml=sigma_yaml,
                evidence=malicious_evidence,
                match_count_threshold=match_count_threshold,
                fixture_name="brute_force_local",
                expected_detection=True,
            )
        )
        fixture_results.append(
            evaluate_rule_against_fixture(
                sigma_yaml=sigma_yaml,
                evidence=benign_evidence,
                match_count_threshold=match_count_threshold,
                fixture_name="benign_local",
                expected_detection=False,
            )
        )

    return DetectionCandidate(
        title=f"Repeated Connection Attempts to Port {dst_port}",
        sigma_yaml=sigma_yaml,
        validation_valid=is_valid,
        validation_errors=validation_errors,
        match_count_threshold=match_count_threshold,
        fixture_results=fixture_results,
    )