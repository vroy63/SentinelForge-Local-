from pydantic import BaseModel, field_validator


class ThreatMapping(BaseModel):
    technique_id: str          # e.g. "T1110"
    technique_name: str        # e.g. "Brute Force"
    tactics: list[str]         # e.g. ["credential-access"]
    stix_source_url: str       # provenance -- the official ATT&CK reference URL
    supporting_evidence_ids: list[str]
    hypothesis_claim: str      # the hypothesis text this mapping was derived from
    rationale: str

    @field_validator("supporting_evidence_ids")
    @classmethod
    def must_have_evidence(cls, v):
        if not v:
            raise ValueError(
                "A ThreatMapping must cite at least one evidence ID -- "
                "mappings without linked evidence are invalid (spec exit test)."
            )
        return v

    @field_validator("stix_source_url")
    @classmethod
    def must_have_stix_source(cls, v):
        if not v or not v.startswith("http"):
            raise ValueError(
                "A ThreatMapping must cite a valid STIX source URL -- "
                "mappings without provenance are invalid (spec exit test)."
            )
        return v
