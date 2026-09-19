from datetime import datetime, timezone

from pydantic import BaseModel, Field

from schemas.hypothesis import Hypothesis


class InvestigationReport(BaseModel):
    case_id: str
    evidence_count: int
    hypotheses: list[Hypothesis]
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
