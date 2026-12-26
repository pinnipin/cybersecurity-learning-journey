
from copy import deepcopy
from contextlib import redirect_stdout
from io import StringIO

from detection_reporter import (
    generate_detection_statistics,
    format_detection_report
)

from tests.fixtures import (
    make_alert,
    make_failure,
    make_result
)

from tests.runner import run_tests
from tests.report_assertions import get_section, assert_field, assert_evidence

def generate_report(result, show_alert_details=False):
    statistics = generate_detection_statistics(result)

    return format_detection_report(
        statistics,
        result,
        show_alert_details
    )


# ========================================
# EXECUTION STATUS TESTS
# ========================================

# Test 1: Completed execution
def test_completed_execution():
    result = make_result()

    report = generate_report(result)

    assert_field(report, "Execution status:", "COMPLETED")
    assert_field(report, "Eligible records:", 10)

    assert (
        "All enabled rules executed successfully"
        in report
    )


# Test 2: Partial execution
def test_partial_execution():
    result = make_result(
        failures=[make_failure("RULE_A")]
    )

    report = generate_report(result)

    assert_field(report, "Execution status:", "PARTIAL")
    assert "Some enabled rules failed" in report


# Test 3: Failed execution
def test_failed_execution():
    result = make_result(
        failures=[
            make_failure("RULE_A"),
            make_failure("RULE_B")
        ]
    )

    report = generate_report(result)

    assert_field(report, "Execution status:", "FAILED")
    assert "All enabled rules failed" in report


# Test 4: Disabled execution
def test_disabled_execution():
    result = make_result(enabled=set())

    report = generate_report(result)

    assert_field(report, "Execution status:", "DISABLED")
    assert "Detection disabled by configuration" in report


# ========================================
# ZERO ELIGIBLE RECORD TESTS
# ========================================

# Test 5: Completed with zero eligible records
def test_empty_completed_execution():
    result = make_result(eligible_count=0)

    report = generate_report(result)

    assert_field(report, "Execution status:", "COMPLETED")
    assert_field(report, "Eligible records:", 0)

    assert (
        "No eligible records were available for detection"
        in report
    )

    assert (
        "All enabled rules executed successfully"
        in report
    )


# Test 6: Partial with zero eligible records
def test_empty_partial_execution():
    result = make_result(
        eligible_count=0,
        failures=[make_failure("RULE_A")]
    )

    report = generate_report(result)

    assert_field(report, "Execution status:", "PARTIAL")
    assert_field(report, "Eligible records:", 0)

    assert "Some enabled rules failed" in report

    assert (
        "No eligible records were available for detection"
        in report
    )


# Test 7: Failed with zero eligible records
def test_empty_failed_execution():
    result = make_result(
        eligible_count=0,
        failures=[
            make_failure("RULE_A"),
            make_failure("RULE_B")
        ]
    )

    report = generate_report(result)

    assert_field(report, "Execution status:", "FAILED")
    assert_field(report, "Eligible records:", 0)

    assert "All enabled rules failed" in report

    assert (
        "No eligible records were available for detection"
        in report
    )


# Test 8: Disabled with zero eligible records
def test_empty_disabled_execution():
    result = make_result(
        eligible_count=0,
        enabled=set()
    )

    report = generate_report(result)

    assert_field(report, "Execution status:", "DISABLED")
    assert_field(report, "Eligible records:", 0)

    assert "Detection disabled by configuration" in report

    assert (
        "No eligible records were available for detection"
        in report
    )


# ========================================
# AGGREGATE STATISTICS TESTS
# ========================================

# Test 9: Rule coverage statistics
def test_rule_coverage():
    result = make_result(
        failures=[make_failure("RULE_A")]
    )

    report = generate_report(result)

    assert_field(report, "Supported rules:", 3)
    assert_field(report, "Enabled rules:", 2)
    assert_field(report, "Disabled rules:", 1)
    assert_field(report, "Successful rules:", 1)
    assert_field(report, "Failed rules:", 1)


# Test 10: Severity distribution and ordering
def test_severity_distribution():
    severities = [
        "LOW", "LOW", "MEDIUM",
        "HIGH", "HIGH", "HIGH", "CRITICAL"
    ]

    alerts = [
        make_alert(
            alert_id=f"ALERT-{i:04d}",
            severity=severity
        )
        for i, severity in enumerate(severities, 1)
    ]

    report = generate_report(
        make_result(alerts=alerts)
    )

    summary = get_section(
        report,
        "ALERT SUMMARY",
        "ALERTS BY RULE"
    )

    assert_field(summary, "Total alerts:", 7)
    assert_field(summary, "CRITICAL:", 1)
    assert_field(summary, "HIGH:", 3)
    assert_field(summary, "MEDIUM:", 1)
    assert_field(summary, "LOW:", 2)

    assert (
        summary.index("CRITICAL:")
        < summary.index("HIGH:")
        < summary.index("MEDIUM:")
        < summary.index("LOW:")
    )


# Test 11: Affected record percentage
def test_affected_record_formatting():
    result = make_result(
        alerts=[make_alert()],
        eligible_count=3
    )

    report = generate_report(result)

    assert_field(
        report,
        "Unique affected records:",
        "1/3"
    )

    assert_field(
        report,
        "Affected percentage:",
        "33.33%"
    )

    # Also verify zero-denominator formatting.
    empty_report = generate_report(
        make_result(eligible_count=0)
    )

    assert_field(
        empty_report,
        "Unique affected records:",
        "0/0"
    )

    assert_field(
        empty_report,
        "Affected percentage:",
        "0.00%"
    )


# ========================================
# PER-RULE STATISTICS TESTS
# ========================================

# Test 12: Alphabetical rule ordering
def test_alphabetical_rule_ordering():
    result = make_result(
        alerts=[
            make_alert(
                "ALERT-0001",
                "RULE_C"
            ),
            make_alert(
                "ALERT-0002",
                "RULE_A"
            )
        ],
        supported={"RULE_A", "RULE_B", "RULE_C"},
        enabled={"RULE_A", "RULE_B", "RULE_C"}
    )

    report = generate_report(result)

    section = get_section(
        report,
        "ALERTS BY RULE",
        "AFFECTED RECORDS"
    )

    assert_field(section, "RULE_A", 1)
    assert_field(section, "RULE_B", 0)
    assert_field(section, "RULE_C", 1)

    assert (
        section.index("RULE_A")
        < section.index("RULE_B")
        < section.index("RULE_C")
    )


# Test 13: Disabled rules excluded
def test_disabled_rule_exclusion():
    result = make_result(
        supported={"RULE_A", "RULE_B", "RULE_C"},
        enabled={"RULE_A"}
    )

    report = generate_report(result)

    section = get_section(
        report,
        "ALERTS BY RULE",
        "AFFECTED RECORDS"
    )

    assert_field(section, "RULE_A", 0)

    assert "RULE_B" not in section
    assert "RULE_C" not in section

    # Also verify the all-disabled scenario.
    disabled_report = generate_report(
        make_result(enabled=set())
    )

    disabled_section = get_section(
        disabled_report,
        "ALERTS BY RULE",
        "AFFECTED RECORDS"
    )

    assert "No enabled rules" in disabled_section


# ========================================
# INDIVIDUAL ALERT TESTS
# ========================================

# Test 14: Alert details disabled by default
def test_alert_details_disabled():
    alert = make_alert()
    result = make_result(alerts=[alert])

    statistics = generate_detection_statistics(result)

    # Omit the optional argument to test its default.
    report = format_detection_report(
        statistics,
        result
    )

    assert_field(report, "Total alerts:", 1)

    assert "Individual alert details are disabled" in report

    assert alert.alert_id not in report
    assert alert.message not in report
    assert alert.record_ids[0] not in report


# Test 15: All alert attributes displayed
def test_individual_alert_attributes():
    alert = make_alert(
        alert_id="ALERT-0042",
        rule_id="RULE_A",
        severity="HIGH",
        record_ids=["RECORD:1", "RECORD:2"]
    )

    report = generate_report(
        make_result(alerts=[alert]),
        show_alert_details=True
    )

    section = get_section(
        report,
        "INDIVIDUAL ALERTS",
        "RULE EXECUTION FAILURES"
    )

    assert_field(section, "Alert ID:", "ALERT-0042")
    assert_field(section, "Rule ID:", "RULE_A")
    assert_field(section, "Severity:", "HIGH")

    assert_field(
        section,
        "First seen:",
        "2026-01-01 12:00:00 UTC"
    )

    assert_field(section, "Message:", alert.message)

    assert_evidence(
        section,
        ["RECORD:1", "RECORD:2"],
    )

    assert (
        "Individual alert details are disabled"
        not in section
    )


# Test 16: Multiple alerts preserve execution order
def test_multiple_alert_details():
    alerts = [
        make_alert("ALERT-0003", "RULE_A"),
        make_alert("ALERT-0001", "RULE_B"),
        make_alert("ALERT-0002", "RULE_A")
    ]

    report = generate_report(
        make_result(alerts=alerts),
        show_alert_details=True
    )

    section = get_section(
        report,
        "INDIVIDUAL ALERTS",
        "RULE EXECUTION FAILURES"
    )

    for alert in alerts:
        assert section.count(alert.alert_id) == 1

    assert (
        section.index("ALERT-0003")
        < section.index("ALERT-0001")
        < section.index("ALERT-0002")
    )


# Test 17: Alert details enabled with no alerts
def test_empty_alert_details():
    report = generate_report(
        make_result(),
        show_alert_details=True
    )

    section = get_section(
        report,
        "INDIVIDUAL ALERTS",
        "RULE EXECUTION FAILURES"
    )

    assert "No alerts generated" in section
    assert "Alert ID:" not in section


# ========================================
# RULE FAILURE TESTS
# ========================================

# Test 18: Failures displayed with alerts hidden
def test_failures_with_hidden_alerts():
    failure = make_failure("RULE_A")

    result = make_result(
        alerts=[make_alert(rule_id="RULE_B")],
        failures=[failure]
    )

    report = generate_report(
        result,
        show_alert_details=False
    )

    assert "Individual alert details are disabled" in report

    section = report.split(
        "RULE EXECUTION FAILURES\n", 1
    )[1]

    assert_field(section, "Rule ID:", failure.rule_id)

    assert_field(
        section,
        "Exception type:",
        failure.exception_type
    )

    assert_field(section, "Message:", failure.message)


# Test 19: Every failure object displayed
def test_multiple_failure_details():
    first = make_failure("RULE_B")
    second = make_failure("RULE_A")
    third = make_failure("RULE_B")

    first.message = "First failure"
    second.message = "Second failure"
    third.message = "Third failure"

    result = make_result(
        failures=[first, second, third]
    )

    report = generate_report(
        result,
        show_alert_details=True
    )

    section = report.split(
        "RULE EXECUTION FAILURES\n", 1
    )[1]

    # Three failure objects but two unique failed rules.
    assert_field(report, "Failed rules:", 2)

    assert section.count("Rule ID:") == 3
    assert section.count("Exception type:") == 3

    assert (
        section.index("First failure")
        < section.index("Second failure")
        < section.index("Third failure")
    )


# Test 20: No rule failures
def test_no_rule_failures():
    result = make_result()

    report = generate_report(result)

    section = report.split(
        "RULE EXECUTION FAILURES\n", 1
    )[1]

    assert "No rule execution failures" in section
    assert "Exception type:" not in section


# ========================================
# INPUT PRESERVATION AND OUTPUT TESTS
# ========================================

# Test 21: Input preservation
def test_input_preservation():
    result = make_result(
        alerts=[
            make_alert(
                rule_id="RULE_A",
                record_ids=["RECORD:1", "RECORD:2"]
            )
        ],
        failures=[make_failure("RULE_B")]
    )

    statistics = generate_detection_statistics(result)

    original_result = deepcopy(result)
    original_statistics = deepcopy(statistics)

    for show_details in (False, True):
        format_detection_report(
            statistics,
            result,
            show_details
        )

        assert result == original_result
        assert statistics == original_statistics


# Test 22: Deterministic output and no printing
def test_deterministic_output():
    result = make_result(
        alerts=[make_alert()],
        failures=[make_failure("RULE_B")]
    )

    statistics = generate_detection_statistics(result)

    captured = StringIO()

    with redirect_stdout(captured):
        first_report = format_detection_report(
            statistics,
            result,
            True
        )

        second_report = format_detection_report(
            statistics,
            result,
            True
        )

    assert isinstance(first_report, str)
    assert first_report == second_report

    assert captured.getvalue() == ""

    headings = [
        "NIDS V1.0 DETECTION REPORT",
        "DETECTION EXECUTION",
        "RULE COVERAGE",
        "ALERT SUMMARY",
        "ALERTS BY RULE",
        "AFFECTED RECORDS",
        "INDIVIDUAL ALERTS",
        "RULE EXECUTION FAILURES"
    ]

    positions = [
        first_report.index(heading)
        for heading in headings
    ]

    assert positions == sorted(positions)


if __name__ == "__main__":
    run_tests(globals())
