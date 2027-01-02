from dataclasses import dataclass
from config import NIDSConfig
from models import Record, DetectionResult, BehaviouralExecutionResult, BehaviouralAlertExecutionResult
from correlation.correlation_execution_models import CorrelationInitialisationResult, CorrelationExecutionResult, FindingAssessmentExecutionResult, FindingOrganisationExecutionResult

@dataclass(frozen=True)
class ApplicationFailure:
    stage: str
    exception_type: str
    message: str

@dataclass(frozen=True)
class ApplicationExecutionResult:
    status: str
    config: NIDSConfig
    failure: ApplicationFailure | None
    records: tuple[Record, ...] | None
    detection_result: DetectionResult | None
    behavioural_execution_result: BehaviouralExecutionResult | None
    behavioural_alert_execution_result: BehaviouralAlertExecutionResult | None
    correlation_initialisation_result: CorrelationInitialisationResult | None
    correlation_execution_result: CorrelationExecutionResult | None
    assessment_execution_result: FindingAssessmentExecutionResult | None
    organisation_execution_result: FindingOrganisationExecutionResult | None
    processing_statistics: dict | None
    detection_statistics: dict | None
    behavioural_statistics: dict | None
    correlation_statistics: dict | None