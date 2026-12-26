from tests.dataset_helpers import (
    make_baseline_config,
    run_application
)

from tests.test_frequency_dataset import (
    EXPECTED_EVIDENCE_IDS
)

from tests.report_assertions import get_section, assert_field, assert_evidence
from tests.runner import run_tests
from main import RECOGNISED_RULES

from tests.coverage_expectations import (
    expected_rule_coverage
)

PORT_RULE_ID = "UNUSUAL_DST_PORT"
FREQUENCY_RULE_ID = "HIGH_CONNECTION_FREQUENCY"

PORT_EVIDENCE_ID = "network_traffic_v1:4"

BOTH_RULE_IDS = {
    PORT_RULE_ID,
    FREQUENCY_RULE_ID
}


def assert_rule_coverage(
    coverage,
    enabled_rule_ids,
    expected_failed_rule_ids
):
    expected = expected_rule_coverage(
        supported_rule_ids=RECOGNISED_RULES,
        enabled_rule_ids=enabled_rule_ids,
        expected_failed_rule_ids=expected_failed_rule_ids
    )

    field_labels = {
        "supported": "Supported rules",
        "enabled": "Enabled rules",
        "disabled": "Disabled rules",
        "successful": "Successful rules",
        "failed": "Failed rules"
    }

    for key, label in field_labels.items():
        assert_field(
            coverage,
            label,
            expected[key]
        )

def make_application_config(
    window=10,
    show_details=False,
    enabled_rules=None
):
    config = make_baseline_config(
        show_details=show_details
    )

    config.enabled_rules = (
        BOTH_RULE_IDS.copy()
        if enabled_rules is None
        else set(enabled_rules)
    )

    config.high_connection_frequency.connection_threshold = 5
    config.high_connection_frequency.window_seconds = window
    config.high_connection_frequency.cooldown_seconds = 5

    return config


def run_frequency_application(
    window=10,
    show_details=False,
    enabled_rules=None
):
    config = make_application_config(
        window=window,
        show_details=show_details,
        enabled_rules=enabled_rules
    )

    return run_application(config)


def split_application_reports(output):
    detection_title = "NIDS V1.0 DETECTION REPORT"

    assert output.count(detection_title) == 1

    processing_report, detection_report = output.split(
        detection_title,
        1
    )

    return (
        processing_report.strip(),
        (detection_title + detection_report).strip()
    )


def get_individual_alert_blocks(output):
    _, detection_report = split_application_reports(
        output
    )

    details = get_section(
        detection_report,
        "INDIVIDUAL ALERTS"
    )

    blocks = []
    current_block = []

    for line in details.splitlines():
        if line.strip().startswith("Alert ID"):
            if current_block:
                blocks.append("\n".join(current_block))

            current_block = [line]

        elif current_block:
            current_block.append(line)

    if current_block:
        blocks.append("\n".join(current_block))

    return blocks


def test_frequency_application_processing_report_preserved():
    baseline_output = run_frequency_application(
        enabled_rules={PORT_RULE_ID}
    )

    multi_rule_output = run_frequency_application()

    baseline_processing, _ = split_application_reports(
        baseline_output
    )

    multi_rule_processing, _ = split_application_reports(
        multi_rule_output
    )

    assert baseline_processing == multi_rule_processing

    assert "NIDS V1.0 PROCESSING REPORT" in (
        multi_rule_processing
    )


def test_frequency_application_eligibility_preserved():
    output = run_frequency_application()

    processing_report, detection_report = (
        split_application_reports(output)
    )

    eligibility = get_section(
        processing_report,
        "DETECTION ELIGIBILITY"
    )

    execution = get_section(
        detection_report,
        "DETECTION EXECUTION"
    )

    assert "100.00%" in eligibility

    assert_field(
        execution,
        "Eligible records",
        35
    )


def test_multi_rule_original_window_summary():
    output = run_frequency_application(window=5)

    _, detection_report = split_application_reports(
        output
    )

    alerts = get_section(
        detection_report,
        "ALERT SUMMARY"
    )

    by_rule = get_section(
        detection_report,
        "ALERTS BY RULE"
    )

    assert_field(alerts, "Total alerts", 1)
    assert_field(alerts, "LOW", 1)
    assert_field(alerts, "MEDIUM", 0)

    assert_field(by_rule, PORT_RULE_ID, 1)
    assert_field(by_rule, FREQUENCY_RULE_ID, 0)


def test_multi_rule_positive_window_execution():
    output = run_frequency_application(window=10)

    _, detection_report = split_application_reports(
        output
    )

    execution = get_section(
        detection_report,
        "DETECTION EXECUTION"
    )

    coverage = get_section(
        detection_report,
        "RULE COVERAGE"
    )

    assert_field(
        execution,
        "Execution status",
        "COMPLETED"
    )

    assert (
        "All enabled rules executed successfully"
        in execution
    )

    assert_rule_coverage(
        coverage,
        enabled_rule_ids=BOTH_RULE_IDS,
        expected_failed_rule_ids=set()
    )


def test_multi_rule_positive_window_alert_summary():
    output = run_frequency_application(window=10)

    _, detection_report = split_application_reports(
        output
    )

    alerts = get_section(
        detection_report,
        "ALERT SUMMARY"
    )

    by_rule = get_section(
        detection_report,
        "ALERTS BY RULE"
    )

    assert_field(alerts, "Total alerts", 2)
    assert_field(alerts, "CRITICAL", 0)
    assert_field(alerts, "HIGH", 0)
    assert_field(alerts, "MEDIUM", 1)
    assert_field(alerts, "LOW", 1)

    assert_field(by_rule, PORT_RULE_ID, 1)
    assert_field(by_rule, FREQUENCY_RULE_ID, 1)


def test_multi_rule_affected_records_summary():
    output = run_frequency_application(window=10)

    _, detection_report = split_application_reports(
        output
    )

    affected = get_section(
        detection_report,
        "AFFECTED RECORDS"
    )

    compact = "".join(affected.split())

    assert "6/35" in compact
    assert "17.14%" in affected


def test_multi_rule_summary_hides_individual_details():
    output = run_frequency_application(
        show_details=False
    )

    _, detection_report = split_application_reports(
        output
    )

    details = get_section(
        detection_report,
        "INDIVIDUAL ALERTS"
    )

    assert (
        "Individual alert details are disabled"
        in details
    )

    assert "ALERT-0001" not in detection_report
    assert "ALERT-0002" not in detection_report

    assert PORT_EVIDENCE_ID not in detection_report

    for record_id in EXPECTED_EVIDENCE_IDS:
        assert record_id not in detection_report


def test_multi_rule_detailed_alert_count_and_order():
    output = run_frequency_application(
        show_details=True
    )

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 2

    assert_field(blocks[0], "Alert ID", "ALERT-0001")
    assert_field(blocks[0], "Rule ID", PORT_RULE_ID)

    assert_field(blocks[1], "Alert ID", "ALERT-0002")
    assert_field(blocks[1], "Rule ID", FREQUENCY_RULE_ID)


def test_multi_rule_unusual_port_alert_details():
    output = run_frequency_application(
        show_details=True
    )

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 2

    port_alert = blocks[0]

    assert_field(port_alert, "Alert ID", "ALERT-0001")
    assert_field(port_alert, "Rule ID", PORT_RULE_ID)
    assert_field(port_alert, "Severity", "LOW")

    assert PORT_EVIDENCE_ID in port_alert

    assert "2026-01-15 09:01:15" in port_alert
    assert_evidence(
        blocks[0],
        [PORT_EVIDENCE_ID],
    )


def test_multi_rule_frequency_alert_details():
    output = run_frequency_application(
        show_details=True
    )

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 2

    frequency_alert = blocks[1]

    assert_field(
        frequency_alert,
        "Alert ID",
        "ALERT-0002"
    )

    assert_field(
        frequency_alert,
        "Rule ID",
        FREQUENCY_RULE_ID
    )

    assert_field(frequency_alert, "Severity", "MEDIUM")

    assert "2026-01-15 09:11:40" in frequency_alert

    assert_evidence(
        blocks[1],
        EXPECTED_EVIDENCE_IDS,
    )


def test_frequency_only_application():
    output = run_frequency_application(
        enabled_rules={FREQUENCY_RULE_ID},
        show_details=True
    )

    _, detection_report = split_application_reports(
        output
    )

    coverage = get_section(
        detection_report,
        "RULE COVERAGE"
    )

    summary = get_section(
        detection_report,
        "ALERT SUMMARY"
    )

    assert_rule_coverage(
        coverage,
        enabled_rule_ids={FREQUENCY_RULE_ID},
        expected_failed_rule_ids=set()
    )

    assert_field(summary, "Total alerts", 1)
    assert_field(summary, "MEDIUM", 1)
    assert_field(summary, "LOW", 0)

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 1

    assert_field(blocks[0], "Alert ID", "ALERT-0001")
    assert_field(blocks[0], "Rule ID", FREQUENCY_RULE_ID)

    assert_evidence(
        blocks[0],
        EXPECTED_EVIDENCE_IDS,
    )


def test_unusual_port_only_application():
    output = run_frequency_application(
        enabled_rules={PORT_RULE_ID},
        show_details=True
    )

    _, detection_report = split_application_reports(
        output
    )

    summary = get_section(
        detection_report,
        "ALERT SUMMARY"
    )

    assert_field(summary, "Total alerts", 1)
    assert_field(summary, "LOW", 1)
    assert_field(summary, "MEDIUM", 0)

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 1

    assert_field(blocks[0], "Alert ID", "ALERT-0001")
    assert_field(blocks[0], "Rule ID", PORT_RULE_ID)

    assert_evidence(
        blocks[0],
        [PORT_EVIDENCE_ID],
    )


def test_all_detection_rules_disabled_application():
    output = run_frequency_application(
        enabled_rules=set(),
        show_details=True
    )

    _, detection_report = split_application_reports(
        output
    )

    execution = get_section(
        detection_report,
        "DETECTION EXECUTION"
    )

    coverage = get_section(
        detection_report,
        "RULE COVERAGE"
    )

    summary = get_section(
        detection_report,
        "ALERT SUMMARY"
    )

    assert_field(
        execution,
        "Execution status",
        "DISABLED"
    )

    assert_field(execution, "Eligible records", 35)

    assert_rule_coverage(
        coverage,
        enabled_rule_ids=set(),
        expected_failed_rule_ids=set()
    )

    assert_field(summary, "Total alerts", 0)

    assert get_individual_alert_blocks(output) == []


def test_multi_rule_application_repeatability():
    first_output = run_frequency_application(
        show_details=True
    )

    second_output = run_frequency_application(
        show_details=True
    )

    assert first_output == second_output

    blocks = get_individual_alert_blocks(
        second_output
    )

    assert len(blocks) == 2

    assert_field(blocks[0], "Alert ID", "ALERT-0001")
    assert_field(blocks[1], "Alert ID", "ALERT-0002")


def test_multi_rule_summary_detailed_consistency():
    summary_output = run_frequency_application(
        show_details=False
    )

    detailed_output = run_frequency_application(
        show_details=True
    )

    summary_processing, summary_detection = (
        split_application_reports(summary_output)
    )

    detailed_processing, detailed_detection = (
        split_application_reports(detailed_output)
    )

    assert summary_processing == detailed_processing

    sections = [
        "DETECTION EXECUTION",
        "RULE COVERAGE",
        "ALERT SUMMARY",
        "ALERTS BY RULE",
        "AFFECTED RECORDS",
        "RULE EXECUTION FAILURES"
    ]

    for section in sections:
        assert get_section(
            summary_detection,
            section
        ) == get_section(
            detailed_detection,
            section
        )


def test_multi_rule_application_no_execution_failures():
    for show_details in (False, True):
        output = run_frequency_application(
            show_details=show_details
        )

        _, detection_report = split_application_reports(
            output
        )

        failures = get_section(
            detection_report,
            "RULE EXECUTION FAILURES"
        )

        assert "No rule execution failures" in failures


if __name__ == "__main__":
    run_tests(globals())