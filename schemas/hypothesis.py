from pydantic import BaseModel, field_validator


class Hypothesis(BaseModel):
    claim: str
    supporting_evidence_ids: list[str] = []
    contradicting_evidence_ids: list[str] = []
    confidence: float  # 0.0 - 1.0
    uncertainty_reason: str | None = None
    next_action: str

    @field_validator("confidence")
    @classmethod
    def confidence_requires_evidence(cls, v, info):
        supporting = info.data.get("supporting_evidence_ids", [])
        if v > 0 and not supporting:
            raise ValueError(
                "A confidence score above 0 requires at least one supporting_evidence_id "
                "(spec §3: 'a confidence score without linked evidence is invalid')."
            )
        return v
