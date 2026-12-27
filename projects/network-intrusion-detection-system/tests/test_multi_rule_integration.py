
from copy import deepcopy
from unittest.mock import patch

from config import get_default_config, HighConnectionFrequencyConfig, UnusualPortConfig
from tests.coverage_expectations import expected_rule_coverage
from main import initialise_rules, RECOGNISED_RULES
from detection_engine import DetectionEngine
from detection_reporter import generate_detection_statistics, format_detection_report
from models import DetectionResult
from tests.fixtures import make_record
from tests.runner import run_tests


PORT_RULE = "UNUSUAL_DST_PORT"
FREQUENCY_RULE = "HIGH_CONNECTION_FREQUENCY"


def make_multi_rule_config():
    config = get_default_config()

    config.enabled_rules = {
        PORT_RULE,
        FREQUENCY_RULE
    }

    config.unusual_port = UnusualPortConfig(
        common_tcp_ports={22, 80, 443, 8000, 8080},
        common_udp_ports={53}
    )

    config.high_connection_frequency = (
        HighConnectionFrequencyConfig(1, 5, 5)
    )

    return config


def make_integration_records():
    record = make_record("TEST:1")
    record.connection.dst_port = 8443

    return [record]


def execute_rules(config=None, records=None):
    if config is None:
        config = make_multi_rule_config()

    if records is None:
        records = make_integration_records()

    rules, initialisation_failures = initialise_rules(config)
    assert initialisation_failures == []
    engine = DetectionEngine(rules)

    alerts, failures = engine.detect(records)

    return DetectionResult(
        alerts=alerts,
        failures=failures,
        eligible_record_count=len(records),
        supported_rule_ids=RECOGNISED_RULES.copy(),
        enabled_rule_ids=config.enabled_rules.copy()
    )


def test_both_rules_execute():
    result = execute_rules()

    assert result.failures == []
    assert len(result.alerts) == 2

    assert {alert.rule_id for alert in result.alerts} == {
        PORT_RULE,
        FREQUENCY_RULE
    }


def test_multi_rule_empty_input():
    result = execute_rules(records=[])

    assert result.alerts == []
    assert result.failures == []
    assert result.eligible_record_count == 0


def test_multi_rule_severity_preservation():
    result = execute_rules()

    severities = {
        alert.rule_id: alert.severity
        for alert in result.alerts
    }

    assert severities == {
        PORT_RULE: "LOW",
        FREQUENCY_RULE: "MEDIUM"
    }


def test_multi_rule_unique_alert_ids():
    result = execute_rules()

    alert_ids = [
        alert.alert_id
        for alert in result.alerts
    ]

    assert len(alert_ids) == 2
    assert None not in alert_ids
    assert len(set(alert_ids)) == 2


def test_multi_rule_alert_order():
    result = execute_rules()

    assert [
        alert.rule_id for alert in result.alerts
    ] == [
        PORT_RULE,
        FREQUENCY_RULE
    ]

    assert [
        alert.alert_id for alert in result.alerts
    ] == [
        "ALERT-0001",
        "ALERT-0002"
    ]


def test_multi_rule_repeatable_execution():
    records = make_integration_records()

    first = execute_rules(records=records)
    second = execute_rules(records=records)

    assert first.alerts == second.alerts
    assert first.failures == second.failures

    assert first.alerts is not second.alerts

    for first_alert, second_alert in zip(
        first.alerts,
        second.alerts
    ):
        assert first_alert is not second_alert

        assert (
            first_alert.record_ids
            is not second_alert.record_ids
        )


def test_multi_rule_execution_statistics():
    result = execute_rules()
    stats = generate_detection_statistics(result)

    assert stats["execution"]["status"] == "COMPLETED"
    assert stats["execution"]["eligible_records"] == 1

    expected_coverage = expected_rule_coverage(
        supported_rule_ids=RECOGNISED_RULES,
        enabled_rule_ids={PORT_RULE, FREQUENCY_RULE},
        expected_failed_rule_ids=set()
    )

    assert stats["rules"] == expected_coverage


def test_multi_rule_alert_statistics():
    result = execute_rules()
    stats = generate_detection_statistics(result)

    assert stats["alerts"]["total"] == 2

    assert stats["alerts"]["by_severity"] == {
        "LOW": 1,
        "MEDIUM": 1,
        "HIGH": 0,
        "CRITICAL": 0
    }

    assert stats["alerts"]["by_rule"] == {
        PORT_RULE: 1,
        FREQUENCY_RULE: 1
    }


def test_overlapping_affected_records():
    result = execute_rules()
    stats = generate_detection_statistics(result)

    assert len(result.alerts) == 2

    for alert in result.alerts:
        assert alert.record_ids == ["TEST:1"]

    assert stats["affected_records"]["count"] == 1
    assert stats["affected_records"]["percentage"] == 100.0


def test_first_rule_failure_isolation():
    config = make_multi_rule_config()
    rules, initialisation_failures = initialise_rules(config)
    assert initialisation_failures == []

    engine = DetectionEngine(rules)
    records = make_integration_records()

    with patch.object(
        rules[0],
        "detect",
        side_effect=RuntimeError("Simulated port rule failure")
    ):
        alerts, failures = engine.detect(records)

    assert len(alerts) == 1
    assert alerts[0].rule_id == FREQUENCY_RULE
    assert alerts[0].alert_id == "ALERT-0001"

    assert len(failures) == 1
    assert failures[0].rule_id == PORT_RULE
    assert failures[0].exception_type == "RuntimeError"
    assert failures[0].stage == "EXECUTION"
    assert failures[0].message == "Simulated port rule failure"


def test_second_rule_failure_isolation():
    config = make_multi_rule_config()
    rules, initialisation_failures = initialise_rules(config)
    assert initialisation_failures == []

    engine = DetectionEngine(rules)
    records = make_integration_records()

    with patch.object(
        rules[1],
        "detect",
        side_effect=RuntimeError(
            "Simulated frequency rule failure"
        )
    ):
        alerts, failures = engine.detect(records)

    assert len(alerts) == 1
    assert alerts[0].rule_id == PORT_RULE
    assert alerts[0].alert_id == "ALERT-0001"

    assert len(failures) == 1
    assert failures[0].rule_id == FREQUENCY_RULE
    assert failures[0].exception_type == "RuntimeError"
    assert failures[0].stage == "EXECUTION"
    assert failures[0].message == (
        "Simulated frequency rule failure"
    )

    result = DetectionResult(
        alerts=alerts,
        failures=failures,
        eligible_record_count=len(records),
        supported_rule_ids=RECOGNISED_RULES.copy(),
        enabled_rule_ids=config.enabled_rules.copy()
    )

    stats = generate_detection_statistics(result)

    assert stats["execution"]["status"] == "PARTIAL"

    expected_coverage = expected_rule_coverage(
        supported_rule_ids=RECOGNISED_RULES,
        enabled_rule_ids={PORT_RULE, FREQUENCY_RULE},
        expected_failed_rule_ids={FREQUENCY_RULE}
    )

    assert stats["rules"] == expected_coverage


def test_multi_rule_summary_report():
    result = execute_rules()
    stats = generate_detection_statistics(result)

    report = format_detection_report(
        stats,
        result,
        show_alert_details=False
    )

    assert isinstance(report, str)
    assert "COMPLETED" in report
    assert PORT_RULE in report
    assert FREQUENCY_RULE in report

    assert "Individual alert details are disabled" in report
    assert "No rule failures" in report

    assert "ALERT-0001" not in report
    assert "ALERT-0002" not in report


def test_multi_rule_detailed_report():
    result = execute_rules()
    stats = generate_detection_statistics(result)

    report = format_detection_report(
        stats,
        result,
        show_alert_details=True
    )

    assert "ALERT-0001" in report
    assert "ALERT-0002" in report

    assert PORT_RULE in report
    assert FREQUENCY_RULE in report
    assert "TEST:1" in report

    assert "Individual alert details are disabled" not in report
    assert "No rule failures" in report


def test_multi_rule_input_preservation():
    records = make_integration_records()
    original = deepcopy(records)

    result = execute_rules(records=records)

    assert len(result.alerts) == 2
    assert result.failures == []
    assert records == original


if __name__ == "__main__":
    run_tests(globals())