
from copy import deepcopy
from datetime import datetime, timezone

from main import prepare_eligible_records
from tests.fixtures import make_record
from tests.runner import run_tests


def make_timed_record(record_id, second):
    record = make_record(record_id)
    record.connection.timestamp = datetime(
        2026, 1, 1, 12, 0, second,
        tzinfo=timezone.utc
    )
    return record


# Test 1: Mixed record categories
def test_mixed_categories():
    a = make_timed_record("A", 1)
    b = make_timed_record("B", 2)
    c = make_record("C", validation_status="INVALID")
    d = make_record("D", parsed=False)

    b.validation_status = "WARNING"

    result = prepare_eligible_records(
        [a, b, c, d],
        [a],
        [b]
    )

    assert result == [a, b]


# Test 2: Chronological ordering
def test_chronological_order():
    a = make_timed_record("A", 30)
    b = make_timed_record("B", 10)
    c = make_timed_record("C", 20)

    result = prepare_eligible_records(
        [a, b, c],
        [a, c],
        [b]
    )

    assert result == [b, c, a]


# Test 3: Stable ordering for identical timestamps
def test_identical_timestamps():
    a = make_timed_record("A", 10)
    b = make_timed_record("B", 10)
    c = make_timed_record("C", 10)

    result = prepare_eligible_records(
        [a, b, c],
        [c, a],
        [b]
    )

    assert result == [a, b, c]


# Test 4: All records ineligible
def test_all_ineligible():
    a = make_record("A", validation_status="INVALID")
    b = make_record("B", parsed=False)

    result = prepare_eligible_records(
        [a, b],
        [],
        []
    )

    assert result == []


# Test 5: Empty input
def test_empty_input():
    result = prepare_eligible_records([], [], [])

    assert result == []


# Test 6: Input preservation
def test_no_mutation():
    a = make_timed_record("A", 30)
    b = make_timed_record("B", 10)
    c = make_timed_record("C", 20)

    records = [a, b, c]
    valid_records = [a, c]
    warning_records = [b]

    original_records = deepcopy(records)
    original_valid = deepcopy(valid_records)
    original_warning = deepcopy(warning_records)

    result = prepare_eligible_records(
        records,
        valid_records,
        warning_records
    )

    assert records == original_records
    assert valid_records == original_valid
    assert warning_records == original_warning

    assert result == [b, c, a]
    assert result is not records
    assert result is not valid_records
    assert result is not warning_records

    # Verify original record objects are retained
    assert result[0] is b
    assert result[1] is c
    assert result[2] is a


if __name__ == "__main__":
    run_tests(globals())