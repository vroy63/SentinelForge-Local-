from pydantic import BaseModel, field_validator


class RiskFinding(BaseModel):
    cve_id: str
    cvss_score: float          # 0.0 - 10.0
    cvss_severity: str         # e.g. "HIGH", "CRITICAL"
    is_kev: bool                # True if in CISA's Known Exploited Vulnerabilities catalog
    epss_score: float           # 0.0 - 1.0, probability of exploitation
    priority_score: float       # 0.0 - 100.0, our computed deterministic priority
    priority_rationale: str
    related_technique_id: str | None = None  # optional link back to a ThreatMapping

    @field_validator("cvss_score")
    @classmethod
    def cvss_in_range(cls, v):
        if not (0.0 <= v <= 10.0):
            raise ValueError("cvss_score must be between 0.0 and 10.0")
        return v

    @field_validator("epss_score")
    @classmethod
    def epss_in_range(cls, v):
        if not (0.0 <= v <= 1.0):
            raise ValueError("epss_score must be between 0.0 and 1.0")
        return v