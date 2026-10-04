from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, Field


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class FixtureTestResult(BaseModel):
    fixture_name: str
    matched_evidence_ids: list[str]
    matched_count: int
    threshold: int
    expected_detection: bool
    actual_detection: bool
    passed: bool


class DetectionCandidate(BaseModel):
    rule_id: str = Field(default_factory=lambda: str(uuid4()))
    title: str
    sigma_yaml: str
    validation_valid: bool
    validation_errors: list[str] = []
    match_count_threshold: int
    fixture_results: list[FixtureTestResult] = []
    approval_status: ApprovalStatus = ApprovalStatus.PENDING

    @property
    def all_fixtures_passed(self) -> bool:
        return len(self.fixture_results) > 0 and all(r.passed for r in self.fixture_results)