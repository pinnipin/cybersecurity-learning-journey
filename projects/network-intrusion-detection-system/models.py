from dataclasses import dataclass, field
from datetime import datetime

@dataclass
class NetworkConnection:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    packet_count: int
    bytes_sent: int
    bytes_received: int
    duration: float
    connection_state: str

@dataclass
class ValidationIssue:
    field: str
    severity: str
    code: str
    message: str


@dataclass
class Record:
    record_id: str
    connection: NetworkConnection | None
    parser_issues: list[ValidationIssue]
    validation_status: str | None
    validation_issues: list[ValidationIssue] | None

@dataclass
class Alert:
    alert_id: str | None
    rule_id: str
    record_ids: list[str]
    severity: str
    first_seen: datetime
    message: str

@dataclass
class RuleFailure:
    rule_id: str
    exception_type: str
    message: str
    stage: str = "EXECUTION"

@dataclass
class DetectionResult:
    alerts: list[Alert]
    failures: list[RuleFailure]
    eligible_record_count: int
    supported_rule_ids: set[str]
    enabled_rule_ids: set[str]

@dataclass(frozen=True)
class BehaviouralObservation:
    src_ip: str
    timestamp: datetime
    connection_count: int
    destination_count: int
    bytes_sent: int
    bytes_received: int
    packet_count: int

@dataclass(frozen=True)
class IOCContext:
    execution_status: str
    window_contaminated: bool

@dataclass
class MetricAnomalyConfig:
    z_score_threshold: int | float
    relative_deviation_threshold: int | float
    absolute_deviation_threshold: int | float
    direction: str
    standard_deviation_floor: int | float = 0.0

@dataclass
class BehaviouralAnomalyConfig:
    connection_count: MetricAnomalyConfig = field(default_factory=lambda: MetricAnomalyConfig(4.0, 1.5, 1, "UPPER", 0.25))
    destination_count: MetricAnomalyConfig = field(default_factory=lambda: MetricAnomalyConfig(4.0, 1.5, 1, "UPPER", 0.25))
    bytes_sent: MetricAnomalyConfig = field(default_factory=lambda: MetricAnomalyConfig(4.0, 1.5, 1000, "BOTH"))
    bytes_received: MetricAnomalyConfig = field(default_factory=lambda: MetricAnomalyConfig(4.0, 1.5, 1000, "BOTH"))
    packet_count: MetricAnomalyConfig = field(default_factory=lambda: MetricAnomalyConfig(4.0, 1.5, 10, "BOTH"))

@dataclass(frozen=True)
class MetricAnomalyResult:
    metric_name: str
    observed_value: int
    baseline_mean: float
    baseline_standard_deviation: float
    method: str
    deviation: float
    threshold: int | float
    direction: str
    is_anomalous: bool
    effective_standard_deviation: int | float | None

@dataclass(frozen=True)
class AnomalyEvaluationResult:
    src_ip: str
    timestamp: datetime
    metric_results: tuple[MetricAnomalyResult, ...]

    @property
    def is_anomalous(self) -> bool:
        return any(result.is_anomalous for result in self.metric_results)

@dataclass(frozen=True)
class ObservationProcessingResult:
    src_ip: str
    timestamp: datetime
    readiness_before: str
    readiness_after: str
    learning_accepted: bool
    rejection_reasons: tuple[str, ...]
    ioc_context: IOCContext
    anomaly_evaluation: AnomalyEvaluationResult | None

@dataclass(frozen=True)
class BehaviouralWindowEntry:
    timestamp: datetime
    dst_ip: str
    packet_count: int
    bytes_sent: int
    bytes_received: int
    ioc_matched: bool
    record_id: str

@dataclass(frozen=True)
class BehaviouralMeasurementResult:
    observation: BehaviouralObservation
    window_contaminated: bool

@dataclass(frozen=True)
class BehaviouralDetectionFailure:
    exception_type: str
    message: str
    stage: str

@dataclass(frozen=True)
class BehaviouralAnomalyEvidence:
    anomaly_evaluation: AnomalyEvaluationResult
    record_ids: tuple[str, ...]    
    first_seen: datetime

@dataclass(frozen=True)
class BehaviouralExecutionResult:
    status: str
    observation_results: tuple[ObservationProcessingResult, ...]
    eligible_record_count: int
    failure: BehaviouralDetectionFailure | None
    anomaly_evidence: tuple[BehaviouralAnomalyEvidence, ...]

    @property
    def processed_observation_count(self) -> int:
        return len(self.observation_results)

@dataclass
class BehaviouralAlert(Alert):
    anomaly_evaluation: AnomalyEvaluationResult
    anomaly_magnitude: float

@dataclass(frozen=True)
class BehaviouralAlertExecutionResult:
    status: str
    alerts: tuple[BehaviouralAlert, ...]
    failure: BehaviouralDetectionFailure | None

@dataclass
class CorrelatedFinding:
    finding_id: str
    alerts: tuple[Alert, ...]
    grouping_record_ids: frozenset[str]
    contributing_record_ids: frozenset[str]
    severity: str | None = None
    priority_score: float | None = None

    @property
    def alert_count(self) -> int:
        return len(self.alerts)

    @property
    def alert_ids(self) -> tuple[str, ...]:
        return tuple(alert.alert_id for alert in self.alerts)

    @property
    def rule_ids(self) -> frozenset[str]:
        return frozenset(alert.rule_id for alert in self.alerts)

    @property
    def first_seen(self) -> datetime:
        return min(alert.first_seen for alert in self.alerts)

    @property
    def is_correlated(self) -> bool:
        return bool(self.grouping_record_ids)

@dataclass(frozen=True)
class FindingOrganisationResult:
    findings: dict[str, CorrelatedFinding]
    children: dict[str, frozenset[str]]

    @property
    def root_finding_ids(self) -> frozenset[str]:
        return frozenset(self.findings.keys() - frozenset().union(*self.children.values()))