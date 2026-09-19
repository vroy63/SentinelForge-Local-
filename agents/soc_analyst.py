from schemas.evidence import SecurityEvidence
from schemas.hypothesis import Hypothesis

BRUTE_FORCE_THRESHOLD = 5


def analyze_evidence(evidence: list[SecurityEvidence]) -> list[Hypothesis]:
    """Deterministic SOC analyst: inspects connection evidence for patterns
    and produces cited, confidence-scored hypotheses."""
    hypotheses: list[Hypothesis] = []

    conn_evidence = [e for e in evidence if e.evidence_type == "connection"]

    counts: dict[tuple[str, int], list[str]] = {}
    for e in conn_evidence:
        key = (e.raw_data.get("src_ip"), e.raw_data.get("dst_port"))
        counts.setdefault(key, []).append(e.evidence_id)

    for (src_ip, dst_port), evidence_ids in counts.items():
        if len(evidence_ids) >= BRUTE_FORCE_THRESHOLD:
            hypotheses.append(
                Hypothesis(
                    claim=(
                        f"{src_ip} made {len(evidence_ids)} rapid connection attempts "
                        f"to port {dst_port}, consistent with a brute-force attack."
                    ),
                    supporting_evidence_ids=evidence_ids,
                    contradicting_evidence_ids=[],
                    confidence=min(0.5 + 0.05 * len(evidence_ids), 0.95),
                    uncertainty_reason=(
                        None if len(evidence_ids) >= 10
                        else "Connection count is above threshold but modest; "
                             "consider correlating with auth failure logs if available."
                    ),
                    next_action="Review source IP reputation and check for successful auth after burst.",
                )
            )

    if not hypotheses:
        hypotheses.append(
            Hypothesis(
                claim="No recognizable attack pattern found in available connection evidence.",
                supporting_evidence_ids=[],
                contradicting_evidence_ids=[],
                confidence=0.0,
                uncertainty_reason="Current rule set only detects repeated-connection patterns; "
                                   "absence of a match does not confirm benign traffic.",
                next_action="Expand evidence types (DNS, HTTP, TLS) or add further rules.",
            )
        )

    return hypotheses
