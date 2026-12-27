from datetime import datetime, timezone
from unittest.mock import patch

from main import main
from config import get_default_config
from models import Alert, RuleFailure, ValidationIssue
from tests.pipeline_helpers import make_pipeline_config, mock_pipeline
from tests.exception_assertions import assert_raises as expect_exception
from tests.fixtures import make_record
from tests.runner import run_tests


def make_timed_record(record_id, second):
    record = make_record(record_id)
    record.connection.timestamp = datetime(
        2026, 1, 1, 12, 0, second,
        tzinfo=timezone.utc
    )
    return record


# Test 1: Configured dataset path
def test_configured_dataset_path():
    config = make_pipeline_config()
    config.data_file_path = "data/custom_dataset.csv"

    with mock_pipeline([], config) as mocks:
        parser, _, _, _ = mocks

        main()

        parser.assert_called_once_with(
            "data/custom_dataset.csv"
        )


# Test 2: Enabled detection
def test_enabled_detection():
    record = make_record("TEST:1")

    with mock_pipeline([record]) as mocks:
        _, engine_class, engine, _ = mocks

        main()

        engine_class.assert_called_once()
        engine.detect.assert_called_once_with([record])

        registered_rules = engine_class.call_args.args[0]

        assert len(registered_rules) == 1
        assert registered_rules[0].rule_id == (
            "UNUSUAL_DST_PORT"
        )


# Test 3: Ingestion-only operation
def test_disabled_detection():
    config = get_default_config()
    config.enabled_rules.clear()

    record = make_record("TEST:1")

    with mock_pipeline([record], config) as mocks:
        parser, engine_class, engine, printer = mocks

        main()

        parser.assert_called_once()
        engine_class.assert_not_called()
        engine.detect.assert_not_called()
        printer.assert_called()


# Test 4: Detection eligibility
def test_eligible_records_only():
    valid = make_record("VALID:1")

    warning = make_record("WARNING:1")
    warning.connection.src_port = None

    invalid = make_record("INVALID:1")
    invalid.connection.packet_count = -1

    failed = make_record("FAILED:1", parsed=False)

    failed.parser_issues.append(
        ValidationIssue(
            "timestamp",
            "ERROR",
            "TEST_PARSE_ERROR",
            "Simulated parsing failure"
        )
    )

    records = [valid, warning, invalid, failed]

    with mock_pipeline(records) as mocks:
        _, _, engine, _ = mocks

        main()

        engine.detect.assert_called_once_with(
            [valid, warning]
        )

        assert valid.validation_status == "VALID"
        assert warning.validation_status == "WARNING"
        assert invalid.validation_status == "INVALID"
        assert failed.validation_status is None


# Test 5: Chronological ordering
def test_chronological_detection_input():
    a = make_timed_record("A", 30)
    b = make_timed_record("B", 10)
    c = make_timed_record("C", 20)

    records = [a, b, c]

    with mock_pipeline(records) as mocks:
        _, _, engine, _ = mocks

        main()

        engine.detect.assert_called_once_with(
            [b, c, a]
        )

        assert records == [a, b, c]


# Test 6: Empty eligible input
def test_empty_eligible_input():
    invalid = make_record("INVALID:1")
    invalid.connection.packet_count = -1

    for records in ([], [invalid]):
        with mock_pipeline(records) as mocks:
            _, _, engine, _ = mocks

            main()

            engine.detect.assert_called_once_with([])


# Test 7: Invalid configuration fails early
def test_invalid_configuration_prevents_ingestion():
    config = make_pipeline_config()
    config.enabled_rules.add("UNKNOWN_RULE")

    with mock_pipeline([], config) as mocks:
        parser, engine_class, engine, _ = mocks

        expect_exception(ValueError, main)

        parser.assert_not_called()
        engine_class.assert_not_called()
        engine.detect.assert_not_called()


# Test 8: Integrity failure prevents detection
def test_integrity_failure_prevents_detection():
    a = make_record("DUPLICATE")
    b = make_record("DUPLICATE")

    with mock_pipeline([a, b]) as mocks:
        _, _, engine, _ = mocks

        expect_exception(RuntimeError, main)

        engine.detect.assert_not_called()


# Test 9: Detection results accepted
def test_detection_results():
    record = make_record("TEST:1")

    alert = Alert(
        alert_id="ALERT-0001",
        rule_id="UNUSUAL_DST_PORT",
        record_ids=[record.record_id],
        severity="LOW",
        first_seen=record.connection.timestamp,
        message="Simulated alert"
    )

    failure = RuleFailure(
        rule_id="UNUSUAL_DST_PORT",
        exception_type="RuntimeError",
        message="Simulated rule failure"
    )

    # Test successful detection and failed detection
    # as separate execution outcomes.
    for result in (
        ([alert], []),
        ([], [failure])
    ):
        with mock_pipeline([record]) as mocks:
            _, _, engine, _ = mocks

            engine.detect.return_value = result

            main()

            engine.detect.assert_called_once_with(
                [record]
            )


# Test 10: Ingestion reporting remains functional
def test_ingestion_reporting():
    valid = make_record("VALID:1")

    invalid = make_record("INVALID:1")
    invalid.connection.packet_count = -1

    with mock_pipeline([valid, invalid]) as mocks:
        _, _, _, printer = mocks

        with (
            patch(
                "main.generate_statistics",
                wraps=__import__(
                    "main"
                ).generate_statistics
            ) as statistics,
            patch(
                "main.format_report",
                wraps=__import__(
                    "main"
                ).format_report
            ) as formatter
        ):
            main()

            statistics.assert_called_once_with(
                [],
                [invalid],
                [],
                [valid]
            )

            formatter.assert_called_once()

            report_stats = formatter.call_args.args[0]

            assert report_stats["ingestion"][
                "total_records"
            ] == 2

            assert report_stats["categorisation"][
                "valid_records"
            ] == 1

            assert report_stats["categorisation"][
                "invalid_records"
            ] == 1

            assert report_stats["eligibility"][
                "eligible_records"
            ] == 1

            printer.assert_called()


if __name__ == "__main__":
    run_tests(globals())