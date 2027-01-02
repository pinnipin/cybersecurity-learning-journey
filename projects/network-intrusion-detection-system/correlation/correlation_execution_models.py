from dataclasses import dataclass
from models import CorrelatedFinding, FindingOrganisationResult
from correlation.correlation_engine import CorrelationEngine
from correlation.finding_prioritiser import FindingPrioritiser

@dataclass(frozen=True)
class CorrelationFailure:
    exception_type: str
    message: str
    stage: str
    finding_id: str | None = None

@dataclass(frozen=True)
class CorrelationInitialisationResult:
    correlation_status: str
    assessment_status: str
    engine: CorrelationEngine | None
    prioritiser: FindingPrioritiser | None
    failures: tuple[CorrelationFailure, ...]

@dataclass(frozen=True)
class CorrelationExecutionResult:
    status: str
    findings: tuple[CorrelatedFinding, ...]
    input_alert_count: int
    failure: CorrelationFailure | None

@dataclass(frozen=True)
class FindingAssessmentExecutionResult:
    status: str
    eligible_finding_count: int
    assessed_finding_count: int
    failure: CorrelationFailure | None

    @property
    def unassessed_finding_count(self) -> int:
        return self.eligible_finding_count - self.assessed_finding_count

@dataclass(frozen=True)
class FindingOrganisationExecutionResult:
    status: str
    organisation_result: FindingOrganisationResult | None
    failure: CorrelationFailure | None