"""Contracts for persisted prediction batches and analyst investigations."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    FiniteFloat,
    StringConstraints,
    model_validator,
)

from backend.schemas import MAX_BATCH_SIZE
from ml.alert_explanations import MAX_FACTORS
from ml.inference import FEATURE_TYPES

IncidentStatus = Literal["open", "investigating", "resolved"]
IncidentFilter = Literal["active", "resolved", "all"]
AlertStatus = Literal["unreviewed", "open", "investigating", "resolved"]
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160, pattern=r"^[^\x00]+$")]
Author = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80, pattern=r"^[^\x00]+$")]
NoteText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000, pattern=r"^[^\x00]+$")]


class AnalysisReceipt(BaseModel):
    batch_id: UUID
    record_count: int
    model_version: str
    decision_threshold: float
    prediction_timestamp: datetime
    alert_ids: list[UUID]


class AlertInfo(BaseModel):
    id: UUID
    batch_id: UUID
    record_index: int
    classification: Literal["suspected_attack"] = "suspected_attack"
    attack_probability: float
    model_version: str
    prediction_timestamp: datetime
    investigation_status: AlertStatus
    incident_id: UUID | None


class AlertFactor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    feature: str
    contribution: FiniteFloat


class AlertExplanationInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: Literal["forest_path_v1"]
    baseline_probability: FiniteFloat = Field(ge=0, le=1)
    factors: list[AlertFactor] = Field(max_length=MAX_FACTORS)
    other_contribution: FiniteFloat

    @model_validator(mode="after")
    def validate_feature_names(self):
        names = {factor.feature for factor in self.factors}
        if len(names) != len(self.factors) or names.difference(FEATURE_TYPES):
            raise ValueError("Unexpected explanation feature.")
        return self


class OfflineTlsEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    version: Literal["TLSv10", "TLSv11", "TLSv12", "TLSv13", "DTLSv10", "DTLSv12"] | None
    established: bool | None


class OfflineFlowEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    dns_queries: list[Annotated[str, StringConstraints(
        min_length=1, max_length=253,
        pattern=r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+example$",
    )]] = Field(max_length=4)
    tls: OfflineTlsEvidence | None


class AlertDetail(AlertInfo):
    offline_flow_evidence: OfflineFlowEvidence | None = None
    explanation: AlertExplanationInfo | None = None


class AlertPage(BaseModel):
    alerts: list[AlertInfo]
    next_cursor: str | None


class AlertCursor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: str
    timestamp: AwareDatetime
    alert_id: UUID


class AlertDay(BaseModel):
    start: AwareDatetime
    count: int


class OverviewSummary(BaseModel):
    total_alerts: int
    unreviewed_alerts: int
    active_incidents: int
    resolved_incidents: int
    trend: list[AlertDay]
    recent_alerts: list[AlertInfo]


class IncidentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: Title
    description: NoteText | None = None
    alert_ids: list[UUID] = Field(min_length=1, max_length=MAX_BATCH_SIZE)

    @model_validator(mode="after")
    def reject_duplicate_alerts(self):
        if len(set(self.alert_ids)) != len(self.alert_ids):
            raise ValueError("Alert IDs must be unique")
        return self


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: Title | None = None
    description: NoteText | None = None
    status: IncidentStatus | None = None

    @model_validator(mode="after")
    def validate_patch(self):
        if not self.model_fields_set:
            raise ValueError("Provide at least one incident field")
        for name in self.model_fields_set & {"title", "status"}:
            if getattr(self, name) is None:
                raise ValueError(f"{name} must not be null")
        return self


class NoteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    author: Author
    text: NoteText


class NoteInfo(NoteCreate):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    incident_id: UUID
    created_at: datetime


class IncidentSummary(BaseModel):
    id: UUID
    title: str
    status: IncidentStatus
    updated_at: AwareDatetime


class IncidentPage(BaseModel):
    incidents: list[IncidentSummary]
    next_cursor: str | None


class IncidentCursor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: IncidentFilter
    limit: int
    updated_at: AwareDatetime
    incident_id: UUID


class IncidentInfo(BaseModel):
    id: UUID
    title: str
    description: str | None
    status: IncidentStatus
    created_at: datetime
    updated_at: datetime
    alert_ids: list[UUID]
    notes: list[NoteInfo]
