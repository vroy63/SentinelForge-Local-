from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, Field


class CaseStatus(str, Enum):
    UPLOADING = "uploading"
    EXTRACTING = "extracting"
    ANALYZING = "analyzing"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"


class InvestigationCase(BaseModel):
    case_id: str = Field(default_factory=lambda: str(uuid4()))
    input_hash: str
    dataset_label: str | None = None
    status: CaseStatus = CaseStatus.UPLOADING
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
