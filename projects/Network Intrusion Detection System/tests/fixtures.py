from models import NetworkConnection, ValidationIssue, Record, Alert, RuleFailure, DetectionResult
from datetime import datetime, timezone


def make_connection() -> NetworkConnection:
    return NetworkConnection(
        timestamp=datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
        src_ip="192.168.1.10",
        dst_ip="192.0.2.10",
        src_port=49152,
        dst_port=443,
        protocol="TCP",
        packet_count=10,
        bytes_sent=1000,
        bytes_received=2000,
        duration=1.5,
        connection_state="ESTABLISHED"
    )


def make_record(
    record_id: str,
    parsed: bool = True,
    parser_issues: list[ValidationIssue] | None = None,
    validation_status: str | None = "VALID",
    validation_issues: list[ValidationIssue] | None = None
) -> Record:
    return Record(
        record_id=record_id,
        connection=make_connection() if parsed else None,
        parser_issues=list(parser_issues or []),
        validation_status=validation_status if parsed else None,
        validation_issues=list(validation_issues or []) if parsed else None
    )


def make_alert(
    alert_id="ALERT-0001",
    rule_id="RULE_A",
    severity="LOW",
    record_ids=None
):
    return Alert(
        alert_id=alert_id,
        rule_id=rule_id,
        record_ids=(
            ["RECORD:1"]
            if record_ids is None
            else list(record_ids)
        ),
        severity=severity,
        first_seen=datetime(
            2026, 1, 1, 12, 0,
            tzinfo=timezone.utc
        ),
        message="Simulated detection alert"
    )


def make_failure(rule_id="RULE_A"):
    return RuleFailure(
        rule_id=rule_id,
        exception_type="RuntimeError",
        message="Simulated rule failure"
    )


def make_result(
    alerts=None,
    failures=None,
    eligible_count=10,
    supported=None,
    enabled=None
):
    return DetectionResult(
        alerts=list(alerts or []),
        failures=list(failures or []),
        eligible_record_count=eligible_count,
        supported_rule_ids=(
            {"RULE_A", "RULE_B", "RULE_C"}
            if supported is None
            else set(supported)
        ),
        enabled_rule_ids=(
            {"RULE_A", "RULE_B"}
            if enabled is None
            else set(enabled)
        )
    )
