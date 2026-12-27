from datetime import datetime, timezone

from main import (
    initialise_rules,
    RECOGNISED_RULES
)

from detection_engine import DetectionEngine
from models import DetectionResult
from detection_reporter import generate_detection_statistics
from tests.runner import run_tests
from tests.coverage_expectations import expected_rule_coverage
from tests.report_assertions import get_section, assert_field, assert_evidence
from tests.dataset_helpers import (
    RULE_ID,
    make_baseline_config,
    load_records,
    categorise_records,
    get_eligible_records,
    run_application,
)

EXPECTED_ALERT_RECORD = "network_traffic_v1:4"
EXPECTED_WARNING_RECORD = "network_traffic_v1:9"

EXPECTED_TIMESTAMP = datetime(
    2026, 1, 15, 9, 1, 15,
    tzinfo=timezone.utc
)


# ========================================
# TEST HELPERS
# ========================================

def execute_detection(config=None):
    if config is None:
        config = make_baseline_config()

    eligible = get_eligible_records()

    rules, initialisation_failures = initialise_rules(config)
    assert initialisation_failures == []
    engine = DetectionEngine(rules)

    alerts, failures = engine.detect(eligible)

    return alerts, failures, eligible


def assert_rule_coverage(
    report,
    enabled_rule_ids,
    expected_failed_rule_ids
):
    expected = expected_rule_coverage(
        supported_rule_ids=RECOGNISED_RULES,
        enabled_rule_ids=enabled_rule_ids,
        expected_failed_rule_ids=expected_failed_rule_ids
    )

    labels = {
        "supported": "Supported rules:",
        "enabled": "Enabled rules:",
        "disabled": "Disabled rules:",
        "successful": "Successful rules:",
        "failed": "Failed rules:"
    }

    for key, label in labels.items():
        assert_field(
            report,
            label,
            expected[key]
        )

# ========================================
# DATA INGESTION AND VALIDATION
# ========================================

# Test 1: Actual CSV ingestion
def test_real_csv_ingestion():
    records = load_records()

    assert len(records) == 35

    assert all(
        record.connection is not None
        for record in records
    )

    assert all(
        not record.parser_issues
        for record in records
    )

    expected_ids = {
        f"network_traffic_v1:{i}"
        for i in range(1, 36)
    }

    actual_ids = {
        record.record_id
        for record in records
    }

    assert actual_ids == expected_ids


# Test 2: Validation and categorisation
def test_real_record_categorisation():
    records = load_records()

    failed, invalid, warning, valid = (
        categorise_records(records)
    )

    assert len(failed) == 0
    assert len(invalid) == 0
    assert len(warning) == 1
    assert len(valid) == 34

    warning_record = warning[0]

    assert (
        warning_record.record_id
        == EXPECTED_WARNING_RECORD
    )

    assert warning_record.validation_status == "WARNING"

    assert warning_record.connection.protocol == "TCP"
    assert warning_record.connection.dst_port is None

    issues = warning_record.validation_issues

    assert len(issues) == 1
    assert issues[0].severity == "WARNING"
    assert issues[0].code == "TCP_NO_DST_PORT"

    assert all(
        record.validation_status == "VALID"
        for record in valid
    )


# Test 3: Detection eligibility
def test_real_detection_eligibility():
    eligible = get_eligible_records()

    assert len(eligible) == 35

    eligible_ids = {
        record.record_id
        for record in eligible
    }

    assert EXPECTED_WARNING_RECORD in eligible_ids

    timestamps = [
        record.connection.timestamp
        for record in eligible
    ]

    assert timestamps == sorted(timestamps)

    assert all(
        record.connection is not None
        for record in eligible
    )


# ========================================
# REAL DETECTION EXECUTION
# ========================================

# Test 4: Exact expected detection
def test_exact_expected_alert():
    alerts, failures, _ = execute_detection()

    assert failures == []
    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.rule_id == RULE_ID

    assert alert.record_ids == [
        EXPECTED_ALERT_RECORD
    ]

    assert alert.severity == "LOW"

    assert (
        EXPECTED_WARNING_RECORD
        not in alert.record_ids
    )


# Test 5: Alert attributes and source consistency
def test_alert_source_consistency():
    alerts, failures, eligible = execute_detection()

    assert failures == []
    assert len(alerts) == 1

    alert = alerts[0]

    records_by_id = {
        record.record_id: record
        for record in eligible
    }

    source_record = records_by_id[
        EXPECTED_ALERT_RECORD
    ]

    connection = source_record.connection

    assert connection.src_ip == "192.168.1.15"
    assert connection.dst_ip == "203.0.113.20"
    assert connection.protocol == "TCP"
    assert connection.dst_port == 8443

    assert connection.timestamp == EXPECTED_TIMESTAMP

    assert alert.alert_id == "ALERT-0001"
    assert alert.rule_id == RULE_ID
    assert alert.severity == "LOW"

    assert alert.record_ids == [
        source_record.record_id
    ]

    assert alert.first_seen == connection.timestamp

    assert alert.message == (
        "Unusual TCP destination port 8443"
    )


# Test 6: Real detection statistics
def test_real_detection_statistics():
    config = make_baseline_config()

    alerts, failures, eligible = execute_detection(
        config
    )

    result = DetectionResult(
        alerts=alerts,
        failures=failures,
        eligible_record_count=len(eligible),
        supported_rule_ids=RECOGNISED_RULES.copy(),
        enabled_rule_ids=config.enabled_rules.copy()
    )

    statistics = generate_detection_statistics(
        result
    )

    assert statistics["execution"] == {
        "status": "COMPLETED",
        "eligible_records": 35
    }

    assert statistics["rules"] == expected_rule_coverage(
    supported_rule_ids=RECOGNISED_RULES,
    enabled_rule_ids={RULE_ID},
    expected_failed_rule_ids=set()
)

    assert statistics["alerts"]["total"] == 1

    assert statistics["alerts"]["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 1
    }

    assert statistics["alerts"]["by_rule"] == {
        RULE_ID: 1
    }

    assert statistics["affected_records"]["count"] == 1

    expected_percentage = 1 / 35 * 100

    actual_percentage = (
        statistics["affected_records"]["percentage"]
    )

    assert abs(
        actual_percentage - expected_percentage
    ) < 1e-9


# ========================================
# COMPLETE APPLICATION EXECUTION
# ========================================

# Test 7: Summary-mode execution
def test_complete_summary_mode():
    config = make_baseline_config(
        show_details=False
    )

    report = run_application(config)

    assert report.count(
        "NIDS V1.0 PROCESSING REPORT"
    ) == 1

    assert report.count(
        "NIDS V1.0 DETECTION REPORT"
    ) == 1

    assert (
        report.index("NIDS V1.0 PROCESSING REPORT")
        < report.index("NIDS V1.0 DETECTION REPORT")
    )

    ingestion = get_section(
        report,
        "INGESTION SUMMARY"
    )

    assert_field(ingestion, "Total records:", 35)
    assert_field(ingestion, "Successfully parsed:", 35)
    assert_field(ingestion, "Failed parsing:", 0)

    assert_field(report, "Valid records:", 34)
    assert_field(report, "Warning records:", 1)
    assert_field(report, "Invalid records:", 0)

    assert_field(report, "Parser errors:", 0)
    assert_field(report, "Parser warnings:", 0)
    assert_field(report, "Validator errors:", 0)
    assert_field(report, "Validator warnings:", 1)

    eligibility = get_section(
        report,
        "DETECTION ELIGIBILITY",
        "NIDS V1.0 DETECTION REPORT"
    )

    assert_field(
        eligibility,
        "Eligible records:",
        "35/35"
    )

    assert_field(
        eligibility,
        "Eligibility percentage:",
        "100.00%"
    )

    assert_field(
        report,
        "Execution status:",
        "COMPLETED"
    )

    execution = get_section(
        report,
        "DETECTION EXECUTION",
        "RULE COVERAGE"
    )

    assert_field(
        execution,
        "Eligible records:",
        35
    )

    assert_rule_coverage(
        report,
        enabled_rule_ids={RULE_ID},
        expected_failed_rule_ids=set()
    )

    assert_field(report, "Total alerts:", 1)
    assert_field(report, "LOW:", 1)
    assert_field(report, RULE_ID, 1)

    assert_field(
        report,
        "Unique affected records:",
        "1/35"
    )

    assert_field(
        report,
        "Affected percentage:",
        "2.86%"
    )

    assert (
        "Individual alert details are disabled"
        in report
    )

    assert "ALERT-0001" not in report
    assert EXPECTED_ALERT_RECORD not in report

    assert "No rule failures" in report


# Test 8: Detailed-mode execution
def test_complete_detailed_mode():
    config = make_baseline_config(
        show_details=True
    )

    report = run_application(config)

    section = get_section(
        report,
        "INDIVIDUAL ALERTS",
        "RULE FAILURES"
    )

    assert_field(section, "Alert ID:", "ALERT-0001")
    assert_field(section, "Rule ID:", RULE_ID)
    assert_field(section, "Severity:", "LOW")

    assert_field(
        section,
        "First seen:",
        "2026-01-15 09:01:15 UTC"
    )

    assert_field(
        section,
        "Message:",
        "Unusual TCP destination port 8443"
    )

    assert_evidence(
        section,
        [EXPECTED_ALERT_RECORD],
    )

    assert section.count("Alert ID:") == 1

    assert (
        "Individual alert details are disabled"
        not in section
    )


# Test 9: Reporting mode consistency
def test_reporting_mode_consistency():
    summary_report = run_application(
        make_baseline_config(False)
    )

    detailed_report = run_application(
        make_baseline_config(True)
    )

    summary_prefix = summary_report.split(
        "INDIVIDUAL ALERTS\n", 1
    )[0]

    detailed_prefix = detailed_report.split(
        "INDIVIDUAL ALERTS\n", 1
    )[0]

    assert summary_prefix == detailed_prefix

    summary_failures = summary_report.split(
        "RULE FAILURES\n", 1
    )[1]

    detailed_failures = detailed_report.split(
        "RULE FAILURES\n", 1
    )[1]

    assert summary_failures == detailed_failures


# Test 10: Disabled detection
def test_real_disabled_detection():
    config = make_baseline_config(
        show_details=True
    )

    config.enabled_rules.clear()

    report = run_application(config)

    assert_field(report, "Total records:", 35)

    assert_field(
        report,
        "Execution status:",
        "DISABLED"
    )

    execution = get_section(
        report,
        "DETECTION EXECUTION",
        "RULE COVERAGE"
    )

    assert_field(
        execution,
        "Eligible records:",
        35
    )
    assert_rule_coverage(
        report,
        enabled_rule_ids=set(),
        expected_failed_rule_ids=set()
    )
    assert_field(report, "Total alerts:", 0)

    assert_field(
        report,
        "Unique affected records:",
        "0/35"
    )

    assert_field(
        report,
        "Affected percentage:",
        "0.00%"
    )

    assert "Detection disabled by configuration" in report
    assert "No enabled rules" in report
    assert "No alerts generated" in report
    assert "No rule failures" in report

    assert "ALERT-0001" not in report


# Test 11: Repeatable application execution
def test_repeatable_execution():
    first_report = run_application(
        make_baseline_config(True)
    )

    second_report = run_application(
        make_baseline_config(True)
    )

    assert first_report == second_report

    assert first_report.count("ALERT-0001") == 1
    assert second_report.count("ALERT-0001") == 1

    assert "ALERT-0002" not in first_report
    assert "ALERT-0002" not in second_report


# ========================================
# CONFIGURATION BEHAVIOUR
# ========================================

# Test 12: Common-port configuration changes
def test_real_common_port_configuration():
    config = make_baseline_config(
        show_details=True
    )

    # Treat 8443 as an expected service port.
    config.unusual_port.common_tcp_ports.add(8443)

    report = run_application(config)

    assert_field(
        report,
        "Execution status:",
        "COMPLETED"
    )

    assert_field(report, "Total alerts:", 0)
    assert_field(report, RULE_ID, 0)

    assert_field(
        report,
        "Affected percentage:",
        "0.00%"
    )

    assert "No alerts generated" in report

    # Restore the baseline and confirm that
    # the expected detection is generated again.
    restored_report = run_application(
        make_baseline_config(True)
    )

    assert_field(restored_report, "Total alerts:", 1)

    restored_details = get_section(
        restored_report,
        "INDIVIDUAL ALERTS",
    )

    assert_evidence(
        restored_details,
        [EXPECTED_ALERT_RECORD],
    )

    assert (
        "Unusual TCP destination port 8443"
        in restored_report
    )


# ========================================
# TEST RUNNER
# ========================================
if __name__ == "__main__":
    run_tests(globals())