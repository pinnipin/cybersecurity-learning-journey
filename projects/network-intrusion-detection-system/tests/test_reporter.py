from copy import deepcopy

from models import ValidationIssue
from reporter import generate_statistics, format_report
from tests.fixtures import make_connection, make_record
from tests.runner import run_tests

def make_issue(severity, code="TEST_ISSUE"):
    return ValidationIssue(
        field="timestamp",
        severity=severity,
        code=code,
        message="Simulated data quality issue",
    )


def make_failed_record(record_id):
    return make_record(
        record_id,
        parsed=False,
        parser_issues=[
            make_issue("ERROR", "TEST_PARSER_ERROR")
        ],
    )


def make_invalid_record(record_id):
    return make_record(
        record_id,
        validation_status="INVALID",
        validation_issues=[
            make_issue("ERROR", "TEST_VALIDATOR_ERROR")
        ],
    )


def make_warning_record(record_id):
    return make_record(
        record_id,
        validation_status="WARNING",
        validation_issues=[
            make_issue("WARNING", "TEST_VALIDATOR_WARNING")
        ],
    )


def make_mixed_dataset():
    failed_parser = [
        make_failed_record("test:1"),
    ]

    invalid = [
        make_invalid_record("test:2"),
        make_invalid_record("test:3"),
    ]

    warning = [
        make_warning_record("test:4"),
        make_warning_record("test:5"),
    ]

    valid = [
        make_record(f"test:{index}")
        for index in range(6, 10)
    ]

    return failed_parser, invalid, warning, valid


def assert_statistics_counts(
    statistics,
    failed,
    invalid,
    warning,
    valid,
    percentage,
):
    assert type(statistics) is dict

    total = failed + invalid + warning + valid
    parsed = invalid + warning + valid
    eligible = warning + valid

    assert statistics["ingestion"]["total_records"] == total
    assert statistics["ingestion"]["parsed_records"] == parsed
    assert statistics["ingestion"]["failed_records"] == failed

    assert statistics["categorisation"]["invalid_records"] == invalid
    assert statistics["categorisation"]["warning_records"] == warning
    assert statistics["categorisation"]["valid_records"] == valid

    assert statistics["eligibility"]["eligible_records"] == eligible

    assert round(
        statistics["eligibility"]["percentage"], 2
    ) == percentage

def test_statistics_empty_dataset():
    statistics = generate_statistics([], [], [], [])

    assert_statistics_counts(
        statistics,
        failed=0,
        invalid=0,
        warning=0,
        valid=0,
        percentage=0,
    )


def test_statistics_all_valid():
    valid = [
        make_record(f"test:{index}")
        for index in range(1, 4)
    ]

    statistics = generate_statistics([], [], [], valid)

    assert_statistics_counts(
        statistics,
        failed=0,
        invalid=0,
        warning=0,
        valid=3,
        percentage=100,
    )


def test_statistics_all_parsing_failures():
    failed_parser = [
        make_failed_record(f"test:{index}")
        for index in range(1, 4)
    ]

    statistics = generate_statistics(
        failed_parser, [], [], []
    )

    assert_statistics_counts(
        statistics,
        failed=3,
        invalid=0,
        warning=0,
        valid=0,
        percentage=0,
    )


def test_statistics_all_invalid():
    invalid = [
        make_invalid_record(f"test:{index}")
        for index in range(1, 4)
    ]

    statistics = generate_statistics([], invalid, [], [])

    assert_statistics_counts(
        statistics,
        failed=0,
        invalid=3,
        warning=0,
        valid=0,
        percentage=0,
    )


def test_statistics_all_warnings():
    warning = [
        make_warning_record(f"test:{index}")
        for index in range(1, 4)
    ]

    statistics = generate_statistics([], [], warning, [])

    assert_statistics_counts(
        statistics,
        failed=0,
        invalid=0,
        warning=3,
        valid=0,
        percentage=100,
    )


def test_statistics_mixed_dataset():
    dataset = make_mixed_dataset()

    statistics = generate_statistics(*dataset)

    assert_statistics_counts(
        statistics,
        failed=1,
        invalid=2,
        warning=2,
        valid=4,
        percentage=66.67,
    )

def test_statistics_multiple_issues_per_record():
    record = make_record(
        "test:1",
        parser_issues=[
            make_issue("WARNING", "PARSER_WARNING_1"),
            make_issue("WARNING", "PARSER_WARNING_2"),
        ],
        validation_status="WARNING",
        validation_issues=[
            make_issue("WARNING", "VALIDATOR_WARNING_1"),
            make_issue("WARNING", "VALIDATOR_WARNING_2"),
            make_issue("WARNING", "VALIDATOR_WARNING_3"),
        ],
    )

    statistics = generate_statistics(
        [], [], [record], []
    )

    assert_statistics_counts(
        statistics,
        failed=0,
        invalid=0,
        warning=1,
        valid=0,
        percentage=100,
    )

    assert statistics["issues"]["parser"]["warnings"] == 2
    assert statistics["issues"]["parser"]["errors"] == 0

    assert statistics["issues"]["validator"]["warnings"] == 3
    assert statistics["issues"]["validator"]["errors"] == 0


def test_statistics_parser_warning_followed_by_error():
    record = make_record(
        "test:1",
        parsed=False,
        parser_issues=[
            make_issue("WARNING", "PARSER_WARNING"),
            make_issue("ERROR", "PARSER_ERROR"),
        ],
    )

    statistics = generate_statistics(
        [record], [], [], []
    )

    assert_statistics_counts(
        statistics,
        failed=1,
        invalid=0,
        warning=0,
        valid=0,
        percentage=0,
    )

    assert statistics["issues"]["parser"]["warnings"] == 1
    assert statistics["issues"]["parser"]["errors"] == 1

    assert statistics["issues"]["validator"]["warnings"] == 0
    assert statistics["issues"]["validator"]["errors"] == 0


def test_statistics_validator_errors_and_warnings():
    record = make_record(
        "test:1",
        validation_status="INVALID",
        validation_issues=[
            make_issue("WARNING", "VALIDATOR_WARNING"),
            make_issue("ERROR", "VALIDATOR_ERROR_1"),
            make_issue("ERROR", "VALIDATOR_ERROR_2"),
        ],
    )

    statistics = generate_statistics(
        [], [record], [], []
    )

    assert_statistics_counts(
        statistics,
        failed=0,
        invalid=1,
        warning=0,
        valid=0,
        percentage=0,
    )

    assert statistics["issues"]["parser"]["warnings"] == 0
    assert statistics["issues"]["parser"]["errors"] == 0

    assert statistics["issues"]["validator"]["warnings"] == 1
    assert statistics["issues"]["validator"]["errors"] == 2

def test_statistics_does_not_mutate_records():
    dataset = make_mixed_dataset()

    original = deepcopy(dataset)

    generate_statistics(*dataset)

    assert dataset == original

def test_format_report_returns_string():
    statistics = generate_statistics([], [], [], [])

    report = format_report(statistics)

    assert isinstance(report, str)
    assert report.strip()


def test_format_report_contains_required_sections():
    statistics = generate_statistics(
        *make_mixed_dataset()
    )

    report = format_report(statistics)

    expected_headings = [
        "NIDS V1.0 PROCESSING REPORT",
        "INGESTION SUMMARY",
        "RECORD CATEGORISATION",
        "DATA QUALITY ISSUES",
        "DETECTION ELIGIBILITY",
    ]

    report_lines = [
        line.strip()
        for line in report.splitlines()
    ]

    positions = []

    for heading in expected_headings:
        assert report_lines.count(heading) == 1
        positions.append(report_lines.index(heading))

    assert positions == sorted(positions)


def test_format_report_mixed_dataset_values():
    statistics = generate_statistics(
        *make_mixed_dataset()
    )

    report = format_report(statistics)

    assert "66.67%" in report

    assert any(
        "".join(line.split()).endswith("6/9")
        for line in report.splitlines()
    )

if __name__ == "__main__":
    run_tests(globals())