
from unittest.mock import patch

from main import main, RECOGNISED_RULES
from config import get_default_config

from detection_reporter import (
    generate_detection_statistics,
    format_detection_report
)

from tests.fixtures import make_record

from tests.pipeline_helpers import (
    mock_pipeline
)

from tests.fixtures import (
    make_alert,
    make_failure
)

from tests.report_assertions import (
    get_section,
    assert_field,
    assert_evidence,
)

from tests.runner import run_tests

RULE_ID = "UNUSUAL_DST_PORT"

def make_single_rule_config():
    config = get_default_config()
    config.enabled_rules = {RULE_ID}
    return config

def get_printed_report(printer, heading):
    reports = [
        call.args[0]
        for call in printer.call_args_list
        if call.args
        and isinstance(call.args[0], str)
        and heading in call.args[0]
    ]

    assert len(reports) == 1, (
        f"Expected exactly one report containing {heading}"
    )

    return reports[0]


def get_detection_report(printer):
    return get_printed_report(
        printer,
        "NIDS V1.0 DETECTION REPORT"
    )


# Test 1: DetectionResult construction
def test_detection_result_construction():
    config = make_single_rule_config()

    valid = make_record("VALID:1")

    warning = make_record("WARNING:1")
    warning.connection.src_port = None

    invalid = make_record("INVALID:1")
    invalid.connection.packet_count = -1

    failed = make_record("FAILED:1", parsed=False)

    alert = make_alert(
        rule_id=RULE_ID,
        record_ids=["VALID:1"]
    )

    records = [valid, warning, invalid, failed]

    with mock_pipeline(records, config) as mocks:
        _, _, engine, _ = mocks

        engine.detect.return_value = ([alert], [])

        with patch(
            "main.generate_detection_statistics",
            wraps=generate_detection_statistics
        ) as statistics:

            main()

            statistics.assert_called_once()

            result = statistics.call_args.args[0]

            assert result.alerts == [alert]
            assert result.failures == []
            assert result.eligible_record_count == 2

            assert result.supported_rule_ids == RECOGNISED_RULES

            assert result.enabled_rule_ids == {
                RULE_ID
            }

# Test 2: Rule metadata ownership
def test_rule_metadata_copied():
    config = get_default_config()

    with mock_pipeline([], config):

        with patch(
            "main.generate_detection_statistics",
            wraps=generate_detection_statistics
        ) as statistics:

            main()

            result = statistics.call_args.args[0]

            assert (
                result.supported_rule_ids
                == RECOGNISED_RULES
            )

            assert (
                result.supported_rule_ids
                is not RECOGNISED_RULES
            )

            assert (
                result.enabled_rule_ids
                == config.enabled_rules
            )

            assert (
                result.enabled_rule_ids
                is not config.enabled_rules
            )

# Test 3: Statistics and result passed to formatter
def test_formatter_receives_correct_inputs():
    config = make_single_rule_config()
    config.show_alert_details = True

    record = make_record("VALID:1")

    alert = make_alert(
        rule_id=RULE_ID,
        record_ids=[record.record_id]
    )

    with mock_pipeline([record], config) as mocks:
        _, _, engine, _ = mocks

        engine.detect.return_value = ([alert], [])

        with (
            patch(
                "main.generate_detection_statistics",
                wraps=generate_detection_statistics
            ) as statistics,
            patch(
                "main.format_detection_report",
                wraps=format_detection_report
            ) as formatter
        ):
            main()

            statistics.assert_called_once()
            formatter.assert_called_once()

            result = statistics.call_args.args[0]

            passed_stats, passed_result, show_details = (
                formatter.call_args.args
            )

            assert passed_result is result

            assert passed_stats == (
                generate_detection_statistics(result)
            )

            assert show_details is True


# Test 4: Alert details hidden by default
def test_default_alert_visibility():
    config = make_single_rule_config()

    assert config.show_alert_details is False

    record = make_record("VALID:1")

    alert = make_alert(
        rule_id=RULE_ID,
        record_ids=[record.record_id]
    )

    with mock_pipeline([record], config) as mocks:
        _, _, engine, printer = mocks

        engine.detect.return_value = ([alert], [])

        main()

        report = get_detection_report(printer)

        assert (
            "Individual alert details are disabled"
            in report
        )

        assert alert.alert_id not in report
        assert alert.message not in report


# Test 5: Configured alert visibility
def test_enabled_alert_visibility():
    config = make_single_rule_config()
    config.show_alert_details = True

    record = make_record("VALID:1")

    alert = make_alert(
        rule_id=RULE_ID,
        record_ids=[record.record_id]
    )

    with mock_pipeline([record], config) as mocks:
        _, _, engine, printer = mocks

        engine.detect.return_value = ([alert], [])

        main()

        report = get_detection_report(printer)

        assert alert.alert_id in report
        assert alert.message in report
        details = get_section(
            report,
            "INDIVIDUAL ALERTS",
        )

        assert_evidence(
            details,
            [record.record_id],
        )

        assert (
            "Individual alert details are disabled"
            not in report
        )


# Test 6: Disabled detection still reported
def test_disabled_detection_report():
    config = get_default_config()
    config.enabled_rules.clear()

    record = make_record("VALID:1")

    with mock_pipeline([record], config) as mocks:
        _, engine_class, engine, printer = mocks

        main()

        engine_class.assert_not_called()
        engine.detect.assert_not_called()

        report = get_detection_report(printer)

        assert "DISABLED" in report
        assert "Detection disabled by configuration" in report
        assert "No enabled rules" in report


# Test 7: Rule failures reach the reporter
def test_rule_failure_reporting():
    config = make_single_rule_config()
    config.show_alert_details = False

    failure = make_failure(RULE_ID)

    record = make_record("VALID:1")

    with mock_pipeline([record], config) as mocks:
        _, _, engine, printer = mocks

        engine.detect.return_value = ([], [failure])

        main()

        report = get_detection_report(printer)

        assert "All enabled rules failed" in report

        section = get_section(report, "RULE FAILURES")

        assert_field(section, "Rule ID:", failure.rule_id)
        assert_field(section, "Stage:", "EXECUTION")

        assert_field(
            section,
            "Exception type:",
            failure.exception_type
        )

        assert_field(section, "Message:", failure.message)

        assert (
            "Individual alert details are disabled"
            in report
        )

# Test 8: Empty dataset
def test_empty_dataset_reporting():
    config = make_single_rule_config()

    with mock_pipeline([], config) as mocks:
        _, _, engine, printer = mocks

        main()

        engine.detect.assert_called_once_with([])

        report = get_detection_report(printer)

        assert "COMPLETED" in report

        assert (
            "No eligible records were available for detection"
            in report
        )


# Test 9: All records ineligible
def test_all_ineligible_reporting():
    config = make_single_rule_config()

    invalid = make_record("INVALID:1")
    invalid.connection.packet_count = -1

    failed = make_record("FAILED:1", parsed=False)

    with mock_pipeline([invalid, failed], config) as mocks:
        _, _, engine, printer = mocks

        main()

        engine.detect.assert_called_once_with([])

        report = get_detection_report(printer)

        assert "COMPLETED" in report

        assert (
            "No eligible records were available for detection"
            in report
        )


# Test 10: Successful execution without alerts
def test_successful_no_alert_reporting():
    config = make_single_rule_config()
    config.show_alert_details = True

    record = make_record("VALID:1")

    with mock_pipeline([record], config) as mocks:
        _, _, engine, printer = mocks

        engine.detect.return_value = ([], [])

        main()

        report = get_detection_report(printer)

        assert "COMPLETED" in report
        assert "No alerts generated" in report

        section = get_section(report, "RULE FAILURES")

        assert "No rule failures" in section
        assert "Stage:" not in section


# Test 11: Both reports printed in order
def test_report_printing_order():
    record = make_record("VALID:1")

    with mock_pipeline([record]) as mocks:
        _, _, _, printer = mocks

        main()

        assert printer.call_count == 2

        first_report = printer.call_args_list[0].args[0]
        second_report = printer.call_args_list[1].args[0]

        assert (
            "NIDS V1.0 PROCESSING REPORT"
            in first_report
        )

        assert (
            "NIDS V1.0 DETECTION REPORT"
            in second_report
        )


# Test 12: Integrity failure prevents reporting
def test_integrity_failure_prevents_reporting():
    first = make_record("DUPLICATE")
    second = make_record("DUPLICATE")

    with mock_pipeline([first, second]) as mocks:
        _, _, engine, printer = mocks

        with (
            patch(
                "main.generate_detection_statistics"
            ) as statistics,
            patch(
                "main.format_detection_report"
            ) as formatter
        ):
            try:
                main()
            except RuntimeError:
                pass
            else:
                raise AssertionError(
                    "Expected integrity failure"
                )

            engine.detect.assert_not_called()
            statistics.assert_not_called()
            formatter.assert_not_called()
            printer.assert_not_called()


if __name__ == "__main__":
    run_tests(globals())
