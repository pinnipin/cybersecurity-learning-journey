from dataclasses import dataclass
from datetime import datetime, timedelta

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