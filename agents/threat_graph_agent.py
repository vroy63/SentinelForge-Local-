from schemas.hypothesis import Hypothesis
from schemas.threat_graph import ThreatMapping
from tools.attack_adapter import search_techniques_by_keyword

# Simple keyword -> ATT&CK search term mapping.
# Deliberately small and explicit for the MVP (spec MVP boundary).
PATTERN_KEYWORDS = {
    "brute-force": "brute force",
    "brute force": "brute force",
}


def map_hypotheses_to_attack(hypotheses: list[Hypothesis]) -> list[ThreatMapping]:
    mappings: list[ThreatMapping] = []

    for hyp in hypotheses:
        if not hyp.supporting_evidence_ids:
            continue  # nothing to cite; skip mapping unsupported hypotheses

        claim_lower = hyp.claim.lower()
        for keyword, search_term in PATTERN_KEYWORDS.items():
            if keyword in claim_lower:
                results = search_techniques_by_keyword(search_term)
                # Prefer the top-level technique (e.g. T1110 over T1110.001)
                # by choosing IDs with no dot.
                top_level = [r for r in results if "." not in (r["technique_id"] or "")]
                chosen = top_level[0] if top_level else (results[0] if results else None)

                if chosen and chosen["technique_id"] and chosen["stix_url"]:
                    mappings.append(
                        ThreatMapping(
                            technique_id=chosen["technique_id"],
                            technique_name=chosen["name"],
                            tactics=chosen["tactics"],
                            stix_source_url=chosen["stix_url"],
                            supporting_evidence_ids=hyp.supporting_evidence_ids,
                            hypothesis_claim=hyp.claim,
                            rationale=(
                                "Hypothesis matched keyword '" + keyword + "', mapped to "
                                "ATT&CK technique " + chosen["technique_id"] + " (" + chosen["name"] + ")."
                            ),
                        )
                    )
                break  # one mapping per hypothesis for now

    return mappings
