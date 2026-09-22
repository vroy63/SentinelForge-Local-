def compute_priority_score(cvss_score: float, epss_score: float, is_kev: bool) -> tuple[float, str]:
    """Deterministic, explainable vulnerability priority score (0-100).

    Weighting:
      - CVSS severity contributes up to 40 points (cvss_score / 10 * 40)
      - EPSS exploit probability contributes up to 30 points (epss_score * 30)
      - Active exploitation (CISA KEV) contributes a flat 30 points if true

    Returns (priority_score, rationale) so every score is human-explainable,
    matching the spec's 'explainable priority' requirement for this agent.
    """
    if not (0.0 <= cvss_score <= 10.0):
        raise ValueError("cvss_score must be between 0.0 and 10.0")
    if not (0.0 <= epss_score <= 1.0):
        raise ValueError("epss_score must be between 0.0 and 1.0")

    cvss_component = (cvss_score / 10.0) * 40.0
    epss_component = epss_score * 30.0
    kev_component = 30.0 if is_kev else 0.0

    priority_score = round(cvss_component + epss_component + kev_component, 2)

    rationale = (
        f"CVSS {cvss_score}/10 contributed {round(cvss_component, 1)} pts; "
        f"EPSS {epss_score:.2f} contributed {round(epss_component, 1)} pts; "
        f"CISA KEV status contributed {kev_component} pts "
        f"({'actively exploited' if is_kev else 'not currently in KEV catalog'})."
    )

    return priority_score, rationale