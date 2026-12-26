from copy import deepcopy
from datetime import datetime, timezone, timedelta

from models import Alert, DetectionResult
from tests.fixtures import make_record
from rules.base import DetectionRule
from rules.destination_diversity import DestinationDiversityRule
from detection_engine import DetectionEngine
from detection_reporter import generate_detection_statistics, format_detection_report
from tests.report_assertions import get_section, assert_field, assert_evidence
from tests.runner import run_tests


def assert_diversity_report_summary(report: str) -> None:
    assert isinstance(report, str)

    lines = [
        line.strip()
        for line in report.splitlines()
    ]

    assert lines.count("NIDS V1.0 DETECTION REPORT") == 1

    execution = get_section(
        report,
        "DETECTION EXECUTION",
        "RULE COVERAGE"
    )

    assert_field(execution, "Execution status:", "COMPLETED")
    assert_field(execution, "Eligible records:", "1")

    coverage = get_section(
        report,
        "RULE COVERAGE",
        "ALERT SUMMARY"
    )

    assert_field(coverage, "Supported rules:", "1")
    assert_field(coverage, "Enabled rules:", "1")
    assert_field(coverage, "Disabled rules:", "0")
    assert_field(coverage, "Successful rules:", "1")
    assert_field(coverage, "Failed rules:", "0")

    severity_summary = get_section(
        report,
        "ALERT SUMMARY",
        "ALERTS BY RULE"
    )

    assert_field(severity_summary, "Total alerts:", "1")
    assert_field(severity_summary, "CRITICAL:", "0")
    assert_field(severity_summary, "HIGH:", "0")
    assert_field(severity_summary, "MEDIUM:", "1")
    assert_field(severity_summary, "LOW:", "0")

    rule_summary = get_section(
        report,
        "ALERTS BY RULE",
        "AFFECTED RECORDS"
    )

    assert_field(
        rule_summary,
        "DESTINATION_DIVERSITY",
        "1"
    )

    affected = get_section(
        report,
        "AFFECTED RECORDS",
        "INDIVIDUAL ALERTS"
    )

    assert_field(
        affected,
        "Unique affected records:",
        "1/1"
    )

    assert_field(
        affected,
        "Affected percentage:",
        "100.00%"
    )

    failure_section = get_section(
        report,
        "RULE EXECUTION FAILURES"
    )

    assert "No rule execution failures" in [
        line.strip()
        for line in failure_section.splitlines()
    ]

def make_diversity_alert():
    rule = DestinationDiversityRule(2, 10, 5)

    first_record = make_record("TEST:1")
    second_record = make_record("TEST:2")

    first_record.connection.dst_ip = "192.0.2.10"
    second_record.connection.dst_ip = "192.0.2.20"

    second_record.connection.timestamp = (
        first_record.connection.timestamp
        + timedelta(seconds=2)
    )

    alerts = rule.detect([
        first_record,
        second_record,
    ])

    assert len(alerts) == 1, (
        f"Expected exactly one diversity alert, "
        f"received {len(alerts)}"
    )

    return alerts[0]

def execute_diversity_integration(records):
    rule = DestinationDiversityRule(1, 10, 5)
    engine = DetectionEngine([rule])

    alerts, failures = engine.detect(records)

    return DetectionResult(
        alerts=alerts,
        failures=failures,
        eligible_record_count=len(records),
        supported_rule_ids={"DESTINATION_DIVERSITY"},
        enabled_rule_ids={"DESTINATION_DIVERSITY"},
    )

def test_valid_integer_configuration():
    rule = DestinationDiversityRule(5, 10, 5)

    assert rule._diversity_threshold == 5
    assert rule._window_seconds == 10
    assert rule._cooldown_seconds == 5


def test_valid_float_durations():
    rule = DestinationDiversityRule(5, 10.5, 2.5)

    assert rule._window_seconds == 10.5
    assert rule._cooldown_seconds == 2.5


def test_zero_cooldown_accepted():
    rule = DestinationDiversityRule(5, 10, 0)

    assert rule._cooldown_seconds == 0


def test_minimum_positive_threshold():
    rule = DestinationDiversityRule(1, 10, 5)

    assert rule._diversity_threshold == 1


def test_none_configuration_rejected():
    invalid_configurations = [
        (None, 10, 5),
        (5, None, 5),
        (5, 10, None),
    ]

    for configuration in invalid_configurations:
        try:
            DestinationDiversityRule(*configuration)
        except TypeError:
            pass
        else:
            raise AssertionError(
                f"Expected TypeError for {configuration}"
            )


def test_string_threshold_rejected():
    try:
        DestinationDiversityRule("5", 10, 5)
    except TypeError:
        pass
    else:
        raise AssertionError("Expected TypeError")


def test_float_threshold_rejected():
    try:
        DestinationDiversityRule(5.0, 10, 5)
    except TypeError:
        pass
    else:
        raise AssertionError("Expected TypeError")


def test_boolean_configuration_rejected():
    invalid_configurations = [
        (True, 10, 5),
        (5, True, 5),
        (5, 10, False),
    ]

    for configuration in invalid_configurations:
        try:
            DestinationDiversityRule(*configuration)
        except TypeError:
            pass
        else:
            raise AssertionError(
                f"Expected TypeError for {configuration}"
            )


def test_string_window_rejected():
    try:
        DestinationDiversityRule(5, "10", 5)
    except TypeError:
        pass
    else:
        raise AssertionError("Expected TypeError")


def test_string_cooldown_rejected():
    try:
        DestinationDiversityRule(5, 10, "5")
    except TypeError:
        pass
    else:
        raise AssertionError("Expected TypeError")


def test_negative_threshold_rejected():
    try:
        DestinationDiversityRule(-1, 10, 5)
    except ValueError:
        pass
    else:
        raise AssertionError("Expected ValueError")


def test_zero_threshold_rejected():
    try:
        DestinationDiversityRule(0, 10, 5)
    except ValueError:
        pass
    else:
        raise AssertionError("Expected ValueError")


def test_negative_window_rejected():
    try:
        DestinationDiversityRule(5, -10, 5)
    except ValueError:
        pass
    else:
        raise AssertionError("Expected ValueError")


def test_zero_window_rejected():
    try:
        DestinationDiversityRule(5, 0, 5)
    except ValueError:
        pass
    else:
        raise AssertionError("Expected ValueError")


def test_negative_cooldown_rejected():
    try:
        DestinationDiversityRule(5, 10, -1)
    except ValueError:
        pass
    else:
        raise AssertionError("Expected ValueError")


def test_nonfinite_window_rejected():
    invalid_values = [
        float("inf"),
        float("-inf"),
        float("nan"),
    ]

    for value in invalid_values:
        try:
            DestinationDiversityRule(5, value, 5)
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"Expected ValueError for window {value}"
            )


def test_nonfinite_cooldown_rejected():
    invalid_values = [
        float("inf"),
        float("-inf"),
        float("nan"),
    ]

    for value in invalid_values:
        try:
            DestinationDiversityRule(5, 10, value)
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"Expected ValueError for cooldown {value}"
            )


def test_rule_id():
    rule = DestinationDiversityRule(5, 10, 5)

    assert rule.rule_id == "DESTINATION_DIVERSITY"


def test_rule_name():
    rule = DestinationDiversityRule(5, 10, 5)

    assert rule.rule_name == "High destination diversity detected"


def test_detection_rule_inheritance():
    rule = DestinationDiversityRule(5, 10, 5)

    assert isinstance(rule, DetectionRule)
    assert callable(rule.detect)

def test_empty_input():
    rule = DestinationDiversityRule(5, 10, 5)

    assert rule.detect([]) == []


def test_empty_input_returns_list():
    rule = DestinationDiversityRule(5, 10, 5)

    result = rule.detect([])

    assert isinstance(result, list)


def test_empty_results_are_independent():
    rule = DestinationDiversityRule(5, 10, 5)

    first_result = rule.detect([])
    second_result = rule.detect([])

    assert first_result is not second_result


def test_missing_connection_handled():
    rule = DestinationDiversityRule(5, 10, 5)
    record = make_record("TEST:1", parsed=False)

    assert record.connection is None
    assert rule.detect([record]) == []


def test_missing_connection_not_modified():
    rule = DestinationDiversityRule(5, 10, 5)
    record = make_record("TEST:1", parsed=False)
    original = deepcopy(record)

    rule.detect([record])

    assert record == original


def test_single_record_below_threshold():
    rule = DestinationDiversityRule(5, 10, 5)

    record = make_record("TEST:1")
    result = rule.detect([record])

    assert isinstance(result, list)
    assert result == []


def test_single_record_not_modified():
    rule = DestinationDiversityRule(5, 10, 5)
    record = make_record("TEST:1")
    original = deepcopy(record)

    rule.detect([record])

    assert record == original


def test_configuration_unchanged_after_execution():
    rule = DestinationDiversityRule(5, 10, 5)
    original = deepcopy(vars(rule))

    rule.detect([make_record("TEST:1")])

    assert vars(rule) == original

def test_alert_object_type():
    alert = make_diversity_alert()

    assert isinstance(alert, Alert)


def test_alert_id_initially_none():
    alert = make_diversity_alert()

    assert alert.alert_id is None


def test_alert_rule_id():
    alert = make_diversity_alert()

    assert alert.rule_id == "DESTINATION_DIVERSITY"


def test_alert_severity():
    alert = make_diversity_alert()

    assert alert.severity == "MEDIUM"


def test_alert_record_ids():
    alert = make_diversity_alert()

    assert isinstance(alert.record_ids, list)
    assert alert.record_ids == [
        "TEST:1",
        "TEST:2",
    ]


def test_alert_timestamp():
    alert = make_diversity_alert()

    assert isinstance(alert.first_seen, datetime)

    assert alert.first_seen == datetime(
        2026, 1, 1, 12, 0,
        tzinfo=timezone.utc
    )

    assert alert.first_seen.utcoffset() == timedelta(0)


def test_alert_message():
    alert = make_diversity_alert()

    assert isinstance(alert.message, str)
    assert alert.message.strip()

    assert "192.168.1.10" in alert.message


def test_alert_objects_are_independent():
    first = make_diversity_alert()
    second = make_diversity_alert()

    assert first == second
    assert first is not second

    first.severity = "HIGH"

    assert second.severity == "MEDIUM"


def test_alert_evidence_lists_are_independent():
    first = make_diversity_alert()
    second = make_diversity_alert()

    assert first.record_ids is not second.record_ids

    first.record_ids.append("TEST:3")

    assert first.record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]

    assert second.record_ids == [
        "TEST:1",
        "TEST:2",
    ]

def test_repeated_execution_is_consistent():
    rule = DestinationDiversityRule(1, 10, 5)
    records = [make_record("TEST:1")]

    first = rule.detect(records)
    second = rule.detect(records)

    assert len(first) == 1
    assert first == second


def test_execution_does_not_retain_observations():
    rule = DestinationDiversityRule(2, 10, 5)
    record = make_record("TEST:1")

    first = rule.detect([record])

    second_record = make_record("TEST:2")
    second_record.connection.dst_ip = "192.0.2.20"

    second = rule.detect([second_record])

    assert first == []
    assert second == []


def test_execution_does_not_retain_cooldown():
    rule = DestinationDiversityRule(1, 10, 60)
    records = [make_record("TEST:1")]

    first = rule.detect(records)
    second = rule.detect(records)

    assert len(first) == 1
    assert len(second) == 1


def test_empty_execution_after_alert():
    rule = DestinationDiversityRule(1, 10, 5)

    first = rule.detect([make_record("TEST:1")])
    second = rule.detect([])

    assert len(first) == 1
    assert second == []


def test_multiple_records_not_modified():
    rule = DestinationDiversityRule(1, 10, 0)

    records = [
        make_record("TEST:1"),
        make_record("TEST:2"),
        make_record("TEST:3"),
    ]

    original = deepcopy(records)

    alerts = rule.detect(records)

    assert len(alerts) == 3
    assert records == original


def test_record_order_preserved():
    rule = DestinationDiversityRule(1, 10, 0)

    records = [
        make_record("TEST:3"),
        make_record("TEST:1"),
        make_record("TEST:2"),
    ]

    original_ids = [
        record.record_id for record in records
    ]

    rule.detect(records)

    assert [
        record.record_id for record in records
    ] == original_ids


def test_instance_state_unchanged_after_alert():
    rule = DestinationDiversityRule(1, 10, 5)
    original = deepcopy(vars(rule))

    alerts = rule.detect([make_record("TEST:1")])

    assert len(alerts) == 1
    assert vars(rule) == original


def test_generated_alert_objects_are_independent():
    rule = DestinationDiversityRule(1, 10, 0)

    records = [
        make_record("TEST:1"),
        make_record("TEST:2"),
    ]

    alerts = rule.detect(records)

    assert len(alerts) == 2
    assert all(isinstance(alert, Alert) for alert in alerts)
    assert alerts[0] is not alerts[1]


def test_generated_evidence_lists_are_independent():
    rule = DestinationDiversityRule(1, 10, 0)

    records = [
        make_record("TEST:1"),
        make_record("TEST:2"),
    ]

    alerts = rule.detect(records)

    assert len(alerts) == 2
    assert alerts[0].record_ids == ["TEST:1"]
    assert alerts[1].record_ids == ["TEST:1", "TEST:2"]

    assert alerts[0].record_ids is not alerts[1].record_ids

    alerts[0].record_ids.append("TEST:EXTRA")

    assert alerts[1].record_ids == ["TEST:1", "TEST:2"]


def test_previous_results_preserved_after_execution():
    rule = DestinationDiversityRule(1, 10, 0)

    first = rule.detect([make_record("TEST:1")])
    original = deepcopy(first)

    second_record = make_record("TEST:2")
    second_record.connection.timestamp += timedelta(seconds=1)

    second = rule.detect([second_record])

    assert len(first) == 1
    assert len(second) == 1
    assert first == original
    assert first is not second
    assert first[0] is not second[0]
    assert first[0].record_ids is not second[0].record_ids

def test_engine_accepts_destination_diversity_rule():
    rule = DestinationDiversityRule(1, 10, 5)
    engine = DetectionEngine([rule])

    assert isinstance(engine, DetectionEngine)


def test_engine_executes_destination_diversity_rule():
    result = execute_diversity_integration(
        [make_record("TEST:1")]
    )

    assert len(result.alerts) == 1
    assert result.failures == []
    assert isinstance(result.alerts[0], Alert)


def test_engine_assigns_diversity_alert_id():
    result = execute_diversity_integration(
        [make_record("TEST:1")]
    )

    assert len(result.alerts) == 1
    assert result.alerts[0].alert_id == "ALERT-0001"


def test_engine_preserves_diversity_alert_properties():
    record = make_record("TEST:1")
    rule = DestinationDiversityRule(1, 10, 5)

    expected = rule.detect([record])[0]

    result = execute_diversity_integration([record])
    actual = result.alerts[0]

    assert actual.rule_id == expected.rule_id
    assert actual.record_ids == expected.record_ids
    assert actual.severity == expected.severity
    assert actual.first_seen == expected.first_seen
    assert actual.message == expected.message


def test_engine_repeated_diversity_execution():
    rule = DestinationDiversityRule(1, 10, 5)
    engine = DetectionEngine([rule])
    records = [make_record("TEST:1")]

    first_alerts, first_failures = engine.detect(records)
    second_alerts, second_failures = engine.detect(records)

    assert first_failures == []
    assert second_failures == []

    assert len(first_alerts) == 1
    assert len(second_alerts) == 1

    assert first_alerts[0].alert_id == "ALERT-0001"
    assert second_alerts[0].alert_id == "ALERT-0002"

    assert first_alerts[0].record_ids == ["TEST:1"]
    assert second_alerts[0].record_ids == ["TEST:1"]


def test_engine_empty_diversity_execution():
    result = execute_diversity_integration([])

    assert result.alerts == []
    assert result.failures == []
    assert result.eligible_record_count == 0

def test_diversity_detection_execution_statistics():
    result = execute_diversity_integration(
        [make_record("TEST:1")]
    )

    statistics = generate_detection_statistics(result)

    assert statistics["execution"]["status"] == "COMPLETED"
    assert statistics["execution"]["eligible_records"] == 1

    assert statistics["rules"]["supported"] == 1
    assert statistics["rules"]["enabled"] == 1
    assert statistics["rules"]["disabled"] == 0
    assert statistics["rules"]["successful"] == 1
    assert statistics["rules"]["failed"] == 0


def test_diversity_alert_statistics():
    result = execute_diversity_integration(
        [make_record("TEST:1")]
    )

    statistics = generate_detection_statistics(result)

    assert statistics["alerts"]["total"] == 1

    assert statistics["alerts"]["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 1,
        "LOW": 0,
    }

    assert statistics["alerts"]["by_rule"] == {
        "DESTINATION_DIVERSITY": 1,
    }

    assert statistics["affected_records"]["count"] == 1
    assert statistics["affected_records"]["percentage"] == 100.0

def test_diversity_summary_report_compatibility():
    result = execute_diversity_integration(
        [make_record("TEST:1")]
    )

    statistics = generate_detection_statistics(result)

    report = format_detection_report(
        statistics,
        result,
        show_alert_details=False,
    )

    assert_diversity_report_summary(report)

    details = get_section(
        report,
        "INDIVIDUAL ALERTS",
        "RULE EXECUTION FAILURES"
    )

    detail_lines = [
        line.strip()
        for line in details.splitlines()
        if line.strip()
    ]

    assert detail_lines.count(
        "Individual alert details are disabled"
    ) == 1

    assert "ALERT-0001" not in report
    assert "TEST:1" not in report

    forbidden_fields = (
        "Alert ID:",
        "Rule ID:",
        "Record IDs:",
        "Severity:",
        "First seen:",
        "Message:",
    )

    assert not any(
        line.startswith(forbidden_fields)
        for line in detail_lines
    )


def test_diversity_detailed_report_compatibility():
    result = execute_diversity_integration(
        [make_record("TEST:1")]
    )

    statistics = generate_detection_statistics(result)

    report = format_detection_report(
        statistics,
        result,
        show_alert_details=True,
    )

    assert_diversity_report_summary(report)

    details = get_section(
        report,
        "INDIVIDUAL ALERTS",
        "RULE EXECUTION FAILURES"
    )

    assert_field(
        details,
        "Alert ID:",
        "ALERT-0001"
    )

    assert_field(
        details,
        "Rule ID:",
        "DESTINATION_DIVERSITY"
    )

    assert_field(
        details,
        "Severity:",
        "MEDIUM"
    )

    assert_field(
        details,
        "First seen:",
        "2026-01-01 12:00:00 UTC"
    )

    assert_field(
        details,
        "Message:",
        result.alerts[0].message
    )

    assert_evidence(
        details,
        ["TEST:1"],
    )

    assert (
        "Individual alert details are disabled"
        not in report
    )

if __name__ == "__main__":
    run_tests(globals())