from detection_engine import DetectionEngine
from detection_reporter import generate_detection_statistics, format_detection_report
from copy import deepcopy
from datetime import datetime, timezone, timedelta
from rules.base import DetectionRule
from rules.high_connection_frequency import HighConnectionFrequencyRule
from models import Alert, DetectionResult
from tests.fixtures import make_record
from tests.runner import run_tests
from tests.exception_assertions import assert_raises
from tests.report_assertions import get_section, assert_field, assert_evidence



def test_rule_inheritance():
    rule = HighConnectionFrequencyRule(5, 10, 20)
    assert isinstance(rule, DetectionRule)


def test_rule_metadata():
    rule = HighConnectionFrequencyRule(5, 10, 20)

    assert rule.rule_id == "HIGH_CONNECTION_FREQUENCY"
    assert rule.rule_name == "High connection frequency detected"


def test_integer_configuration():
    HighConnectionFrequencyRule(5, 10, 20)


def test_fractional_durations():
    HighConnectionFrequencyRule(5, 10.5, 20.5)


def test_zero_cooldown():
    HighConnectionFrequencyRule(5, 10, 0)


def test_invalid_threshold_types():
    for value in (True, False, 5.0, "5", None, [], {}):
        assert_raises(
            TypeError,
            HighConnectionFrequencyRule,
            value, 10, 20
        )


def test_invalid_window_types():
    for value in (True, False, "10", None, [], {}):
        assert_raises(
            TypeError,
            HighConnectionFrequencyRule,
            5, value, 20
        )


def test_invalid_cooldown_types():
    for value in (True, False, "20", None, [], {}):
        assert_raises(
            TypeError,
            HighConnectionFrequencyRule,
            5, 10, value
        )


def test_nonpositive_threshold():
    for value in (0, -1, -100):
        assert_raises(
            ValueError,
            HighConnectionFrequencyRule,
            value, 10, 20
        )


def test_nonpositive_window():
    for value in (0, -1, -0.5):
        assert_raises(
            ValueError,
            HighConnectionFrequencyRule,
            5, value, 20
        )


def test_negative_cooldown():
    for value in (-1, -0.5):
        assert_raises(
            ValueError,
            HighConnectionFrequencyRule,
            5, 10, value
        )


def test_nonfinite_window():
    for value in (
        float("inf"),
        float("-inf"),
        float("nan")
    ):
        assert_raises(
            ValueError,
            HighConnectionFrequencyRule,
            5, value, 20
        )


def test_nonfinite_cooldown():
    for value in (
        float("inf"),
        float("-inf"),
        float("nan")
    ):
        assert_raises(
            ValueError,
            HighConnectionFrequencyRule,
            5, 10, value
        )


def test_large_integer_threshold():
    HighConnectionFrequencyRule(10**1000, 10, 20)


def test_empty_input():
    rule = HighConnectionFrequencyRule(5, 10, 20)

    result = rule.detect([])

    assert isinstance(result, list)
    assert result == []


def test_independent_empty_results():
    rule = HighConnectionFrequencyRule(5, 10, 20)

    first = rule.detect([])
    second = rule.detect([])

    assert first == second
    assert first is not second


def test_missing_connection():
    rule = HighConnectionFrequencyRule(5, 10, 20)

    record = make_record("TEST:1", parsed=False)

    result = rule.detect([record])

    assert result == []


def test_all_connections_missing():
    rule = HighConnectionFrequencyRule(5, 10, 20)

    records = [
        make_record("TEST:1", parsed=False),
        make_record("TEST:2", parsed=False),
        make_record("TEST:3", parsed=False)
    ]

    assert rule.detect(records) == []


def test_mixed_connection_availability():
    rule = HighConnectionFrequencyRule(2, 10, 20)

    records = [
        make_record("TEST:1", parsed=False),
        make_record("TEST:2"),
        make_record("TEST:3", parsed=False),
        make_record("TEST:4"),
    ]

    result = rule.detect(records)

    assert isinstance(result, list)
    assert len(result) == 1

    alert = result[0]

    assert alert.record_ids == [
        "TEST:2",
        "TEST:4",
    ]

    assert alert.first_seen == (
        records[1].connection.timestamp
    )


def test_input_preservation():
    rule = HighConnectionFrequencyRule(5, 10, 20)

    records = [
        make_record("TEST:1"),
        make_record("TEST:2"),
        make_record("TEST:3")
    ]

    original = deepcopy(records)

    rule.detect(records)

    assert records == original


def test_record_identity_preservation():
    rule = HighConnectionFrequencyRule(5, 10, 20)

    records = [
        make_record("TEST:1"),
        make_record("TEST:2")
    ]

    original_records = list(records)
    original_connections = [
        record.connection for record in records
    ]

    rule.detect(records)

    for i, record in enumerate(records):
        assert record is original_records[i]
        assert record.connection is original_connections[i]


def test_repeatable_execution():
    rule = HighConnectionFrequencyRule(5, 10, 20)

    records = [
        make_record("TEST:1"),
        make_record("TEST:2"),
    ]

    first = rule.detect(records)
    second = rule.detect(records)

    assert isinstance(first, list)
    assert isinstance(second, list)

    assert first == []
    assert second == []

    assert first is not second


def test_independent_execution():
    rule = HighConnectionFrequencyRule(3, 10, 20)

    dataset_a = [
        make_record("A:1"),
        make_record("A:2"),
    ]

    dataset_b = [
        make_record("B:1"),
        make_record("B:2"),
    ]

    first = rule.detect(dataset_a)
    actual = rule.detect(dataset_b)

    fresh_rule = HighConnectionFrequencyRule(3, 10, 20)
    expected = fresh_rule.detect(dataset_b)

    assert first == []
    assert actual == []
    assert expected == []

    assert actual == expected


def test_result_collection_independence():
    rule = HighConnectionFrequencyRule(5, 10, 20)

    records = [make_record("TEST:1")]

    first = rule.detect(records)
    second = rule.detect(records)

    assert first is not second


def test_utc_timestamp_compatibility():
    rule = HighConnectionFrequencyRule(2, 10, 20)

    first = make_record("TEST:1")
    second = make_record("TEST:2")

    first.connection.timestamp = datetime(
        2026, 1, 15, 12, 0, 0,
        tzinfo=timezone.utc
    )

    second.connection.timestamp = datetime(
        2026, 1, 15, 12, 0, 5,
        tzinfo=timezone.utc
    )

    result = rule.detect([first, second])

    assert isinstance(result, list)
    assert len(result) == 1

    alert = result[0]

    assert alert.record_ids == [
        "TEST:1",
        "TEST:2",
    ]

    assert alert.first_seen == datetime(
        2026, 1, 15, 12, 0, 0,
        tzinfo=timezone.utc
    )

    assert alert.first_seen.utcoffset() == timedelta(0)


def test_calendar_boundary_compatibility():
    rule = HighConnectionFrequencyRule(2, 10, 20)

    first = make_record("TEST:1")
    second = make_record("TEST:2")

    first.connection.timestamp = datetime(
        2026, 1, 31, 23, 59, 59,
        tzinfo=timezone.utc
    )

    second.connection.timestamp = datetime(
        2026, 2, 1, 0, 0, 1,
        tzinfo=timezone.utc
    )

    result = rule.detect([first, second])

    assert isinstance(result, list)
    assert len(result) == 1

    alert = result[0]

    assert alert.record_ids == [
        "TEST:1",
        "TEST:2",
    ]

    assert alert.first_seen == datetime(
        2026, 1, 31, 23, 59, 59,
        tzinfo=timezone.utc
    )


def test_alert_output_type():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    record = make_record("TEST:1")

    result = rule.detect([record])

    assert len(result) == 1
    assert isinstance(result[0], Alert)


def test_alert_metadata():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    alert = rule.detect([make_record("TEST:1")])[0]

    assert alert.alert_id is None
    assert alert.rule_id == rule.rule_id
    assert alert.severity == "MEDIUM"


def test_alert_timestamp_type():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    record = make_record("TEST:1")

    alert = rule.detect([record])[0]

    assert isinstance(alert.first_seen, datetime)
    assert alert.first_seen == record.connection.timestamp


def test_alert_record_reference():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    record = make_record("TEST:1")

    alert = rule.detect([record])[0]

    assert isinstance(alert.record_ids, list)
    assert alert.record_ids == [record.record_id]


def test_alert_message_type():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    alert = rule.detect([make_record("TEST:1")])[0]

    assert isinstance(alert.message, str)
    assert alert.message.strip()


def test_nonempty_result_repeatability():
    rule = HighConnectionFrequencyRule(2, 10, 60)

    records = [
        make_record("TEST:1"),
        make_record("TEST:2"),
    ]

    first = rule.detect(records)
    second = rule.detect(records)

    assert len(first) == 1
    assert len(second) == 1

    assert first[0].record_ids == [
        "TEST:1",
        "TEST:2",
    ]

    assert second[0].record_ids == [
        "TEST:1",
        "TEST:2",
    ]

    assert first == second


def test_alert_object_independence():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    records = [make_record("TEST:1")]

    first = rule.detect(records)
    second = rule.detect(records)

    assert first[0] is not second[0]
    assert first[0].record_ids is not second[0].record_ids


def test_alert_evidence_independence():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    record = make_record("TEST:1")

    first = rule.detect([record])
    second = rule.detect([record])

    first[0].record_ids.clear()

    assert second[0].record_ids == ["TEST:1"]
    assert record.record_id == "TEST:1"


def test_nonempty_result_input_preservation():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    records = [make_record("TEST:1")]
    original = deepcopy(records)

    result = rule.detect(records)

    assert result
    assert records == original


def test_engine_accepts_frequency_rule():
    rule = HighConnectionFrequencyRule(1, 10, 0)

    engine = DetectionEngine([rule])

    assert isinstance(engine, DetectionEngine)


def test_engine_empty_execution():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    engine = DetectionEngine([rule])

    alerts, failures = engine.detect([])

    assert alerts == []
    assert failures == []


def test_engine_alert_id_assignment():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    engine = DetectionEngine([rule])

    alerts, failures = engine.detect([
        make_record("TEST:1")
    ])

    assert failures == []
    assert len(alerts) == 1
    assert alerts[0].alert_id == "ALERT-0001"


def test_engine_repeated_execution():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    engine = DetectionEngine([rule])

    records = [make_record("TEST:1")]

    first, first_failures = engine.detect(records)
    second, second_failures = engine.detect(records)

    assert first_failures == []
    assert second_failures == []

    assert first[0].alert_id == "ALERT-0001"
    assert second[0].alert_id == "ALERT-0002"

    assert first[0].rule_id == second[0].rule_id
    assert first[0].record_ids == second[0].record_ids
    assert first[0].severity == second[0].severity
    assert first[0].first_seen == second[0].first_seen
    assert first[0].message == second[0].message


def test_engine_input_preservation():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    engine = DetectionEngine([rule])

    records = [make_record("TEST:1")]
    original = deepcopy(records)

    engine.detect(records)

    assert records == original


def test_frequency_statistics_compatibility():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    engine = DetectionEngine([rule])

    alerts, failures = engine.detect([
        make_record("TEST:1")
    ])

    result = DetectionResult(
        alerts=alerts,
        failures=failures,
        eligible_record_count=1,
        supported_rule_ids={"HIGH_CONNECTION_FREQUENCY"},
        enabled_rule_ids={"HIGH_CONNECTION_FREQUENCY"}
    )

    stats = generate_detection_statistics(result)

    assert stats["execution"] == {
        "status": "COMPLETED",
        "eligible_records": 1,
    }

    assert stats["rules"] == {
        "supported": 1,
        "enabled": 1,
        "disabled": 0,
        "successful": 1,
        "failed": 0,
    }

    assert stats["alerts"] == {
        "total": 1,
        "by_severity": {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 1,
            "LOW": 0,
        },
        "by_rule": {
            "HIGH_CONNECTION_FREQUENCY": 1,
        },
    }

    assert stats["affected_records"] == {
        "count": 1,
        "percentage": 100.0,
    }


def test_frequency_report_compatibility():
    rule = HighConnectionFrequencyRule(1, 10, 0)
    engine = DetectionEngine([rule])

    alerts, failures = engine.detect([
        make_record("TEST:1")
    ])

    result = DetectionResult(
        alerts=alerts,
        failures=failures,
        eligible_record_count=1,
        supported_rule_ids={"HIGH_CONNECTION_FREQUENCY"},
        enabled_rule_ids={"HIGH_CONNECTION_FREQUENCY"}
    )

    stats = generate_detection_statistics(result)

    report = format_detection_report(
        stats,
        result,
        show_alert_details=True
    )

    assert isinstance(report, str)

    execution = get_section(
        report,
        "DETECTION EXECUTION",
        "RULE COVERAGE"
    )

    assert_field(
        execution,
        "Execution status:",
        "COMPLETED"
    )

    assert_field(
        execution,
        "Eligible records:",
        "1"
    )

    severity_summary = get_section(
        report,
        "ALERT SUMMARY",
        "ALERTS BY RULE"
    )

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
        "HIGH_CONNECTION_FREQUENCY",
        "1"
    )

    details = get_section(
        report,
        "INDIVIDUAL ALERTS",
        "RULE EXECUTION FAILURES"
    )

    assert_field(details, "Alert ID:", "ALERT-0001")

    assert_field(
        details,
        "Rule ID:",
        "HIGH_CONNECTION_FREQUENCY"
    )

    assert_field(details, "Severity:", "MEDIUM")

    assert_field(
        details,
        "First seen:",
        "2026-01-01 12:00:00 UTC"
    )

    assert_evidence(
        details,
        ["TEST:1"],
    )

    failure_section = get_section(
        report,
        "RULE EXECUTION FAILURES"
    )

    assert "No rule execution failures" in [
        line.strip()
        for line in failure_section.splitlines()
    ]


if __name__ == "__main__":
    run_tests(globals())