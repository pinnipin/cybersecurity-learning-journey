from copy import deepcopy
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from config import get_default_config
from main import main
from detection_engine import DetectionEngine
from detection_reporter import generate_detection_statistics

from rules.unusual_port import UnusualPortRule
from rules.high_connection_frequency import HighConnectionFrequencyRule

from tests.fixtures import make_record
from tests.runner import run_tests
from tests.rule_reference import EXPECTED_RULE_ORDER
from tests.report_assertions import (
    get_section,
    assert_field,
    assert_evidence,
)


PORT = "UNUSUAL_DST_PORT"
FREQUENCY = "HIGH_CONNECTION_FREQUENCY"
DIVERSITY = "DESTINATION_DIVERSITY"
IOC = "KNOWN_MALICIOUS_IP"

SUPPORTED_RULES = {
    PORT,
    FREQUENCY,
    DIVERSITY,
    IOC,
}

BASE_TIME = datetime(
    2026, 1, 1, 12, 0,
    tzinfo=timezone.utc,
)

CANONICAL_SOURCE = "2001:db8::100"

FREQUENCY_ERROR = (
    "Simulated frequency execution failure"
)

PORT_ERROR = (
    "Simulated unusual port execution failure"
)

IOC_ERROR = "No valid malicious IPs supplied"

# ========================================
# CONFIGURATION AND RECORD HELPERS
# ========================================

def make_four_rule_config():
    config = get_default_config()

    config.enabled_rules = SUPPORTED_RULES.copy()
    config.show_alert_details = True

    config.unusual_port.common_tcp_ports = {
        22, 80, 443, 8000, 8080
    }

    config.unusual_port.common_udp_ports = {53}

    config.high_connection_frequency.connection_threshold = 3
    config.high_connection_frequency.window_seconds = 5
    config.high_connection_frequency.cooldown_seconds = 5

    config.destination_diversity.diversity_threshold = 3
    config.destination_diversity.window_seconds = 5
    config.destination_diversity.cooldown_seconds = 5

    config.known_malicious_ip.malicious_ips = {
        "192.0.2.20"
    }

    return config


def make_four_rule_records():
    first = make_record("TEST:1")

    first.connection.src_ip = (
        "2001:0DB8:0000:0000:0000:0000:0000:0100"
    )

    first.connection.dst_ip = "192.0.2.10"
    first.connection.dst_port = 8443
    first.connection.timestamp = BASE_TIME

    second = make_record("TEST:2")

    second.connection.src_ip = "2001:DB8::100"
    second.connection.dst_ip = "192.0.2.20"
    second.connection.src_port = None

    second.connection.timestamp = (
        BASE_TIME + timedelta(seconds=1)
    )

    third = make_record("TEST:3")

    third.connection.src_ip = CANONICAL_SOURCE
    third.connection.dst_ip = "192.0.2.30"

    third.connection.timestamp = (
        BASE_TIME + timedelta(seconds=2)
    )

    invalid = make_record("TEST:4")

    invalid.connection.src_ip = CANONICAL_SOURCE
    invalid.connection.dst_ip = "192.0.2.40"
    invalid.connection.dst_port = 8443
    invalid.connection.packet_count = -1

    invalid.connection.timestamp = (
        BASE_TIME + timedelta(seconds=3)
    )

    failed = make_record(
        "TEST:5",
        parsed=False,
    )

    # Deliberately nonchronological input.
    return [
        third,
        invalid,
        second,
        failed,
        first,
    ]

# ========================================
# APPLICATION EXECUTION HELPER
# ========================================

def execute_four_rule_application(
    config,
    records,
    expected_operational_rule_ids,
):
    original_config = deepcopy(config)

    original_record_order = [
        record.record_id
        for record in records
    ]

    original_record_objects = list(records)

    with (
        patch(
            "main.get_default_config",
            return_value=config,
        ) as config_provider,

        patch(
            "main.csv_parser",
            return_value=records,
        ) as parser,

        patch(
            "main.DetectionEngine",
            wraps=DetectionEngine,
        ) as engine_constructor,

        patch(
            "main.generate_detection_statistics",
            wraps=generate_detection_statistics,
        ) as statistics_generator,

        patch("builtins.print") as printer,
    ):
        main()

        config_provider.assert_called_once_with()

        parser.assert_called_once_with(
            config.data_file_path
        )

        statistics_generator.assert_called_once()

        result = (
            statistics_generator.call_args.args[0]
        )

        if expected_operational_rule_ids:
            engine_constructor.assert_called_once()

            constructed_rules = (
                engine_constructor.call_args.args[0]
            )

            assert [
                rule.rule_id
                for rule in constructed_rules
            ] == expected_operational_rule_ids

        else:
            engine_constructor.assert_not_called()

        assert printer.call_count == 2

        processing_report = (
            printer.call_args_list[0].args[0]
        )

        detection_report = (
            printer.call_args_list[1].args[0]
        )

    assert (
        "NIDS V1.0 PROCESSING REPORT"
        in processing_report
    )

    assert (
        "NIDS V1.0 DETECTION REPORT"
        in detection_report
    )

    assert result.supported_rule_ids == SUPPORTED_RULES
    assert result.enabled_rule_ids == config.enabled_rules

    assert result.enabled_rule_ids is not config.enabled_rules

    assert result.eligible_record_count == 3

    assert config == original_config

    assert [
        record.record_id
        for record in records
    ] == original_record_order

    assert len(records) == len(original_record_objects)

    assert all(
        actual is original
        for actual, original in zip(
            records,
            original_record_objects,
        )
    )

    by_id = {
        record.record_id: record
        for record in records
    }

    assert by_id["TEST:1"].validation_status == "VALID"
    assert by_id["TEST:2"].validation_status == "WARNING"
    assert by_id["TEST:3"].validation_status == "VALID"
    assert by_id["TEST:4"].validation_status == "INVALID"

    assert by_id["TEST:5"].connection is None

    for record_id in ("TEST:1", "TEST:2", "TEST:3"):
        assert (
            by_id[record_id].connection.src_ip
            == CANONICAL_SOURCE
        )

    return result, detection_report

# ========================================
# INTEGRATION ASSERTION HELPERS
# ========================================

def assert_application_coverage(
    result,
    report,
    expected_status,
    expected_failed_ids,
):
    expected_failed_ids = set(expected_failed_ids)

    stats = generate_detection_statistics(result)

    expected_coverage = {
        "supported": 4,
        "enabled": 4,
        "disabled": 0,
        "successful": 4 - len(expected_failed_ids),
        "failed": len(expected_failed_ids),
    }

    assert stats["execution"] == {
        "status": expected_status,
        "eligible_records": 3,
    }

    assert stats["rules"] == expected_coverage

    assert {
        failure.rule_id
        for failure in result.failures
    } == expected_failed_ids

    assert len(result.failures) == len(
        expected_failed_ids
    )

    execution = get_section(
        report,
        "DETECTION EXECUTION",
    )

    assert_field(
        execution,
        "Execution status:",
        expected_status,
    )

    assert_field(execution, "Eligible records:", 3)

    expected_description = {
        "COMPLETED": (
            "All enabled rules executed successfully"
        ),
        "PARTIAL": "Some enabled rules failed",
        "FAILED": "All enabled rules failed",
    }

    assert (
        expected_description[expected_status]
        in execution
    )

    coverage = get_section(
        report,
        "RULE COVERAGE",
    )

    for field, value in expected_coverage.items():
        assert_field(
            coverage,
            f"{field.capitalize()} rules:",
            value,
        )


def assert_application_alerts(
    result,
    report,
    expected_alerting_rule_ids,
):
    expected_alerts = {
        PORT: (
            "LOW",
            ["TEST:1"],
            BASE_TIME,
        ),
        FREQUENCY: (
            "MEDIUM",
            ["TEST:1", "TEST:2", "TEST:3"],
            BASE_TIME,
        ),
        DIVERSITY: (
            "MEDIUM",
            ["TEST:1", "TEST:2", "TEST:3"],
            BASE_TIME,
        ),
        IOC: (
            "HIGH",
            ["TEST:2"],
            BASE_TIME + timedelta(seconds=1),
        ),
    }

    assert len(result.alerts) == len(
        expected_alerting_rule_ids
    )

    assert [
        alert.rule_id
        for alert in result.alerts
    ] == expected_alerting_rule_ids

    expected_severities = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0,
    }

    expected_per_rule = {
        rule_id: 0
        for rule_id in SUPPORTED_RULES
    }

    expected_affected_ids = set()

    for index, (alert, rule_id) in enumerate(
        zip(
            result.alerts,
            expected_alerting_rule_ids,
        ),
        start=1,
    ):
        severity, evidence, first_seen = (
            expected_alerts[rule_id]
        )

        assert alert.alert_id == f"ALERT-{index:04d}"
        assert alert.rule_id == rule_id
        assert alert.severity == severity
        assert alert.record_ids == evidence
        assert alert.first_seen == first_seen

        assert isinstance(alert.message, str)
        assert alert.message.strip()

        if rule_id == IOC:
            assert alert.message == (
                "Threat intelligence match: "
                "destination IP 192.0.2.20"
            )

        expected_severities[severity] += 1
        expected_per_rule[rule_id] += 1
        expected_affected_ids.update(evidence)

    stats = generate_detection_statistics(result)

    assert stats["alerts"] == {
        "total": len(expected_alerting_rule_ids),
        "by_severity": expected_severities,
        "by_rule": expected_per_rule,
    }

    affected_count = len(expected_affected_ids)

    affected_percentage = (
        affected_count / 3 * 100
    )

    assert stats["affected_records"] == {
        "count": affected_count,
        "percentage": affected_percentage,
    }

    summary = get_section(
        report,
        "ALERT SUMMARY",
    )

    assert_field(
        summary,
        "Total alerts:",
        len(expected_alerting_rule_ids),
    )

    for severity, count in expected_severities.items():
        assert_field(
            summary,
            f"{severity}:",
            count,
        )

    per_rule = get_section(
        report,
        "ALERTS BY RULE",
    )

    for rule_id, count in expected_per_rule.items():
        assert_field(per_rule, rule_id, count)

    affected = get_section(
        report,
        "AFFECTED RECORDS",
    )

    assert_field(
        affected,
        "Unique affected records:",
        f"{affected_count}/3",
    )

    assert_field(
        affected,
        "Affected percentage:",
        f"{affected_percentage:.2f}%",
    )


def assert_application_failures(
    result,
    report,
    expected_failures,
):
    actual_failures = [
        (
            failure.rule_id,
            failure.stage,
            failure.exception_type,
            failure.message,
        )
        for failure in result.failures
    ]

    assert actual_failures == expected_failures

    section = get_section(
        report,
        "RULE FAILURES",
    )

    if not expected_failures:
        assert "No rule failures" in section
        assert "Rule ID:" not in section
        assert "Stage:" not in section
        return

    assert "No rule failures" not in section

    blocks = [
        block.strip()
        for block in section.split("Rule ID:")
        if block.strip()
    ]

    assert len(blocks) == len(expected_failures)

    for block, expected in zip(
        blocks,
        expected_failures,
    ):
        block = "Rule ID:" + block

        rule_id, stage, exception_type, message = (
            expected
        )

        assert_field(block, "Rule ID:", rule_id)
        assert_field(block, "Stage:", stage)

        assert_field(
            block,
            "Exception type:",
            exception_type,
        )

        assert_field(block, "Message:", message)


def assert_application_alert_details(
    result,
    report,
    show_details,
):
    section = get_section(
        report,
        "INDIVIDUAL ALERTS",
    )

    if not show_details:
        assert (
            "Individual alert details are disabled"
            in section
        )

        assert "Alert ID:" not in section

        for alert in result.alerts:
            assert alert.alert_id not in section

        return

    assert (
        "Individual alert details are disabled"
        not in section
    )

    if not result.alerts:
        assert "No alerts generated" in section
        assert "Alert ID:" not in section
        return

    blocks = [
        block.strip()
        for block in section.split("Alert ID:")
        if block.strip()
    ]

    assert len(blocks) == len(result.alerts)

    for block, alert in zip(
        blocks,
        result.alerts,
    ):
        block = "Alert ID:" + block

        assert_field(
            block,
            "Alert ID:",
            alert.alert_id,
        )

        assert_field(
            block,
            "Rule ID:",
            alert.rule_id,
        )

        assert_field(
            block,
            "Severity:",
            alert.severity,
        )

        assert_field(
            block,
            "First seen:",
            alert.first_seen.strftime(
                "%Y-%m-%d %H:%M:%S"
            ) + " UTC",
        )

        assert_field(
            block,
            "Message:",
            alert.message,
        )

        assert_evidence(
            block,
            alert.record_ids,
        )


# ========================================
# SUCCESSFUL AND PARTIAL INITIALISATION
# ========================================

# Test 1: Successful four-rule application integration
def test_four_rule_application_integration():
    config = make_four_rule_config()
    records = make_four_rule_records()

    result, report = execute_four_rule_application(
        config,
        records,
        list(EXPECTED_RULE_ORDER),
    )

    assert_application_coverage(
        result,
        report,
        "COMPLETED",
        set(),
    )

    assert_application_alerts(
        result,
        report,
        [PORT, FREQUENCY, DIVERSITY, IOC],
    )

    assert_application_failures(
        result,
        report,
        [],
    )

    assert_application_alert_details(
        result,
        report,
        True,
    )

    assert len(result.alerts) == 4

    assert sum(
        len(alert.record_ids)
        for alert in result.alerts
    ) == 8


# Test 2: Partial initialisation failure
def test_partial_initialisation_failure_application():
    config = make_four_rule_config()
    records = make_four_rule_records()

    config.known_malicious_ip.malicious_ips.clear()
    config.show_alert_details = False

    result, report = execute_four_rule_application(
        config,
        records,
        [PORT, FREQUENCY, DIVERSITY],
    )

    assert_application_coverage(
        result,
        report,
        "PARTIAL",
        {IOC},
    )

    assert_application_alerts(
        result,
        report,
        [PORT, FREQUENCY, DIVERSITY],
    )

    assert_application_failures(
        result,
        report,
        [
            (
                IOC,
                "INITIALISATION",
                "ValueError",
                IOC_ERROR,
            ),
        ],
    )

    assert_application_alert_details(
        result,
        report,
        False,
    )


# ========================================
# COMPLETE INITIALISATION FAILURE
# ========================================

# Test 3: All enabled rules fail to initialise
def test_complete_initialisation_failure_application():
    config = make_four_rule_config()
    records = make_four_rule_records()

    config.unusual_port = None
    config.high_connection_frequency = None
    config.destination_diversity = None
    config.known_malicious_ip.malicious_ips.clear()

    result, report = execute_four_rule_application(
        config,
        records,
        [],
    )

    assert_application_coverage(
        result,
        report,
        "FAILED",
        SUPPORTED_RULES,
    )

    assert_application_alerts(
        result,
        report,
        [],
    )

    assert_application_failures(
        result,
        report,
        [
            (
                PORT,
                "INITIALISATION",
                "TypeError",
                "Config for UNUSUAL_DST_PORT is not "
                "a valid UnusualPortConfig object",
            ),
            (
                FREQUENCY,
                "INITIALISATION",
                "TypeError",
                "Config for HIGH_CONNECTION_FREQUENCY "
                "is not a valid "
                "HighConnectionFrequencyConfig object",
            ),
            (
                DIVERSITY,
                "INITIALISATION",
                "TypeError",
                "Config for DESTINATION_DIVERSITY "
                "is not a valid "
                "DestinationDiversityConfig object",
            ),
            (
                IOC,
                "INITIALISATION",
                "ValueError",
                IOC_ERROR,
            ),
        ],
    )

    assert_application_alert_details(
        result,
        report,
        True,
    )

    assert "DISABLED" not in get_section(
        report,
        "DETECTION EXECUTION",
    )


# ========================================
# MIXED-STAGE FAILURE INTEGRATION
# ========================================

# Test 4: Mixed-stage failures with successful rules
def test_mixed_stage_failure_application():
    config = make_four_rule_config()
    records = make_four_rule_records()

    config.known_malicious_ip.malicious_ips.clear()
    config.show_alert_details = False

    with patch.object(
        HighConnectionFrequencyRule,
        "detect",
        side_effect=RuntimeError(FREQUENCY_ERROR),
    ) as frequency_detect:

        result, report = execute_four_rule_application(
            config,
            records,
            [PORT, FREQUENCY, DIVERSITY],
        )

        frequency_detect.assert_called_once()

        eligible = frequency_detect.call_args.args[0]

        assert [
            record.record_id
            for record in eligible
        ] == [
            "TEST:1",
            "TEST:2",
            "TEST:3",
        ]

    assert_application_coverage(
        result,
        report,
        "PARTIAL",
        {FREQUENCY, IOC},
    )

    assert_application_alerts(
        result,
        report,
        [PORT, DIVERSITY],
    )

    assert_application_failures(
        result,
        report,
        [
            (
                IOC,
                "INITIALISATION",
                "ValueError",
                IOC_ERROR,
            ),
            (
                FREQUENCY,
                "EXECUTION",
                "RuntimeError",
                FREQUENCY_ERROR,
            ),
        ],
    )

    assert_application_alert_details(
        result,
        report,
        False,
    )


# Test 5: Mixed-stage failures with no successful rules
def test_mixed_stage_complete_failure_application():
    config = make_four_rule_config()
    records = make_four_rule_records()

    config.destination_diversity = None
    config.known_malicious_ip.malicious_ips.clear()

    with (
        patch.object(
            UnusualPortRule,
            "detect",
            side_effect=RuntimeError(PORT_ERROR),
        ) as port_detect,

        patch.object(
            HighConnectionFrequencyRule,
            "detect",
            side_effect=RuntimeError(FREQUENCY_ERROR),
        ) as frequency_detect,
    ):
        result, report = execute_four_rule_application(
            config,
            records,
            [PORT, FREQUENCY],
        )

        port_detect.assert_called_once()
        frequency_detect.assert_called_once()

        for detect in (port_detect, frequency_detect):
            eligible = detect.call_args.args[0]

            assert [
                record.record_id
                for record in eligible
            ] == [
                "TEST:1",
                "TEST:2",
                "TEST:3",
            ]

    assert_application_coverage(
        result,
        report,
        "FAILED",
        SUPPORTED_RULES,
    )

    assert_application_alerts(
        result,
        report,
        [],
    )

    assert_application_failures(
        result,
        report,
        [
            (
                DIVERSITY,
                "INITIALISATION",
                "TypeError",
                "Config for DESTINATION_DIVERSITY "
                "is not a valid "
                "DestinationDiversityConfig object",
            ),
            (
                IOC,
                "INITIALISATION",
                "ValueError",
                IOC_ERROR,
            ),
            (
                PORT,
                "EXECUTION",
                "RuntimeError",
                PORT_ERROR,
            ),
            (
                FREQUENCY,
                "EXECUTION",
                "RuntimeError",
                FREQUENCY_ERROR,
            ),
        ],
    )

    assert_application_alert_details(
        result,
        report,
        True,
    )

if __name__ == "__main__":
    run_tests(globals())