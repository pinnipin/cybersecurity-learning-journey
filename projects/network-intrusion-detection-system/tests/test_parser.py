from datetime import datetime, timedelta
from pathlib import Path

from models import NetworkConnection, Record
from parser import csv_parser
from tests.runner import run_tests


FIXTURE_DIRECTORY = (
    Path(__file__).resolve().parent / "fixtures"
)


def parse_and_verify(
    csv_file: str,
) -> tuple[list[Record], list[NetworkConnection]]:

    file_path = FIXTURE_DIRECTORY / csv_file

    records = csv_parser(str(file_path))
    connections = []

    assert isinstance(records, list)

    for record in records:
        assert isinstance(record, Record)

        connection = record.connection

        if connection is None:
            continue

        connections.append(connection)

        assert isinstance(connection, NetworkConnection)
        assert isinstance(connection.timestamp, datetime)
        assert connection.timestamp.utcoffset() == timedelta(0)

        assert isinstance(connection.packet_count, int)
        assert isinstance(connection.bytes_sent, int)
        assert isinstance(connection.bytes_received, int)
        assert isinstance(connection.duration, float)

        if connection.protocol == "ICMP":
            assert connection.src_port is None
            assert connection.dst_port is None

    return records, connections


def expect_parser_value_error(csv_file: str):
    try:
        parse_and_verify(csv_file)
    except ValueError:
        return

    raise AssertionError(
        f"Expected ValueError for {csv_file}"
    )

def test_parser_valid_file():
    records, connections = parse_and_verify(
        "valid.csv"
    )

    assert len(records) == 1
    assert len(connections) == 1

    assert records[0].connection is connections[0]


def test_parser_empty_file():
    expect_parser_value_error("empty.csv")


def test_parser_header_only():
    records, connections = parse_and_verify(
        "header_only.csv"
    )

    assert records == []
    assert connections == []


def test_parser_invalid_headers():
    expect_parser_value_error(
        "invalid_headers.csv"
    )


def test_parser_duplicate_headers():
    expect_parser_value_error(
        "duplicate_headers.csv"
    )


def test_parser_reordered_headers():
    records, connections = parse_and_verify(
        "reordered_headers.csv"
    )

    assert len(records) == 1
    assert len(connections) == 1

    assert records[0].connection is connections[0]

def test_parser_malformed_rows():
    records, connections = parse_and_verify(
        "malformed_rows.csv"
    )

    assert len(connections) == 2


def test_parser_invalid_values():
    records, connections = parse_and_verify(
        "invalid_values.csv"
    )

    assert len(connections) == 2


def test_parser_missing_ports():
    records, connections = parse_and_verify(
        "missing_ports.csv"
    )

    assert len(connections) == 4


def test_parser_out_of_range_values():
    records, connections = parse_and_verify(
        "out_of_range.csv"
    )

    assert len(connections) == 3

def test_parser_record_id_uniqueness():
    records, _ = parse_and_verify(
        "missing_ports.csv"
    )

    record_ids = [
        record.record_id
        for record in records
    ]

    assert len(record_ids) >= 2

    assert len(record_ids) == len(set(record_ids))


def test_parser_record_id_order():
    records, _ = parse_and_verify(
        "missing_ports.csv"
    )

    assert len(records) >= 2

    expected_ids = [
        f"missing_ports:{index}"
        for index in range(1, len(records) + 1)
    ]

    actual_ids = [
        record.record_id
        for record in records
    ]

    assert actual_ids == expected_ids


def test_parser_record_ids_include_failed_records():
    records, connections = parse_and_verify(
        "malformed_rows.csv"
    )

    assert len(connections) == 2
    assert len(records) > len(connections)

    assert any(
        record.connection is None
        for record in records
    )

    expected_ids = [
        f"malformed_rows:{index}"
        for index in range(1, len(records) + 1)
    ]

    actual_ids = [
        record.record_id
        for record in records
    ]

    assert actual_ids == expected_ids

if __name__ == "__main__":
    run_tests(globals())