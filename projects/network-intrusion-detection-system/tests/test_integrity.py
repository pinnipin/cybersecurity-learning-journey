from main import check_integrity
from tests.fixtures import make_record
from tests.runner import run_tests


def expect_runtime_error(expected_message, *args):
    try:
        check_integrity(*args)
    except RuntimeError as error:
        assert str(error) == expected_message
    else:
        raise AssertionError(
            "Expected RuntimeError was not raised"
        )


def make_integrity_records():
    return (
        make_record("test:1"),
        make_record("test:2"),
        make_record("test:3"),
    )


def test_correct_categorisation():
    record_a, record_b, record_c = make_integrity_records()

    records = [record_a, record_b, record_c]

    parser_failed_records = []
    invalid_records = [record_a]
    warning_records = [record_b]
    valid_records = [record_c]

    check_integrity(
        records,
        parser_failed_records,
        invalid_records,
        warning_records,
        valid_records,
    )


def test_empty_dataset():
    records = []

    parser_failed_records = []
    invalid_records = []
    warning_records = []
    valid_records = []

    check_integrity(
        records,
        parser_failed_records,
        invalid_records,
        warning_records,
        valid_records,
    )


def test_missing_record():
    record_a, record_b, record_c = make_integrity_records()

    records = [record_a, record_b, record_c]

    parser_failed_records = []
    invalid_records = []
    warning_records = [record_b]
    valid_records = [record_a]

    expect_runtime_error(
        "Total categorised count does not match uncategorised count",
        records,
        parser_failed_records,
        invalid_records,
        warning_records,
        valid_records,
    )


def test_duplicate_categorisation():
    record_a, record_b, record_c = make_integrity_records()

    records = [record_a, record_b, record_c]

    parser_failed_records = []
    invalid_records = [record_a]
    warning_records = [record_b]
    valid_records = [record_a]

    expect_runtime_error(
        "Duplicate ID found in categorised record lists",
        records,
        parser_failed_records,
        invalid_records,
        warning_records,
        valid_records,
    )


def test_unexpected_record_id():
    record_a, record_b, record_c = make_integrity_records()
    record_d = make_record("test:4")

    records = [record_a, record_b, record_c]

    parser_failed_records = []
    invalid_records = [record_a]
    warning_records = [record_b]
    valid_records = [record_d]

    expect_runtime_error(
        "Categorised IDs do not match uncategorised IDs",
        records,
        parser_failed_records,
        invalid_records,
        warning_records,
        valid_records,
    )


def test_duplicate_original_record_ids():
    record_a, record_b, _ = make_integrity_records()

    records = [record_a, record_a, record_b]

    parser_failed_records = []
    invalid_records = []
    warning_records = [record_b]
    valid_records = [record_a, record_a]

    expect_runtime_error(
        "Duplicate ID found in original records list",
        records,
        parser_failed_records,
        invalid_records,
        warning_records,
        valid_records,
    )


if __name__ == "__main__":
    run_tests(globals())