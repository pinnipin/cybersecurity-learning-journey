from copy import deepcopy
from datetime import datetime, timezone
from ipaddress import ip_address

from normaliser import normalise_ip_addresses
from main import prepare_eligible_records

from rules.high_connection_frequency import (
    HighConnectionFrequencyRule,
)

from rules.destination_diversity import (
    DestinationDiversityRule,
)

from rules.known_malicious_ip import (
    KnownMaliciousIPRule,
)

from tests.fixtures import make_record
from tests.runner import run_tests


EXPANDED_IPV6 = "2001:0DB8:0000:0000:0000:0000:0000:0100"
CANONICAL_IPV6 = "2001:db8::100"

SECOND_EXPANDED_IPV6 = "2001:0DB8:0000:0000:0000:0000:0000:0200"
SECOND_CANONICAL_IPV6 = "2001:db8::200"

IPV4 = "192.0.2.100"

MAPPED_IPV6 = "::FFFF:192.0.2.100"
CANONICAL_MAPPED_IPV6 = str(
    ip_address("::ffff:c000:264")
)


# ========================================
# TEST HELPERS
# ========================================

def make_ip_record(
    record_id,
    src_ip="192.0.2.10",
    dst_ip="198.51.100.10",
    second=0,
    validation_status="VALID",
):
    record = make_record(
        record_id,
        validation_status=validation_status,
    )

    connection = record.connection

    connection.src_ip = src_ip
    connection.dst_ip = dst_ip

    connection.timestamp = datetime(
        2026, 1, 1, 12, 0, second,
        tzinfo=timezone.utc,
    )

    return record


# ========================================
# DIRECT NORMALISER UNIT TESTS
# ========================================

# Test 1: IPv4 and IPv6 canonicalisation
def test_ip_address_normalisation():
    cases = (
        (
            IPV4,
            "198.51.100.100",
            IPV4,
            "198.51.100.100",
        ),
        (
            EXPANDED_IPV6,
            SECOND_EXPANDED_IPV6,
            CANONICAL_IPV6,
            SECOND_CANONICAL_IPV6,
        ),
        (
            CANONICAL_IPV6,
            SECOND_CANONICAL_IPV6,
            CANONICAL_IPV6,
            SECOND_CANONICAL_IPV6,
        ),
        (
            MAPPED_IPV6,
            IPV4,
            CANONICAL_MAPPED_IPV6,
            IPV4,
        ),
        (
            "0:0:0:0:0:0:0:1",
            "0:0:0:0:0:0:0:0",
            "::1",
            "::",
        ),
    )

    records = [
        make_ip_record(
            f"TEST:{index}",
            src_ip=src,
            dst_ip=dst,
        )
        for index, (src, dst, _, _) in enumerate(
            cases,
            start=1,
        )
    ]

    result = normalise_ip_addresses(records)

    assert result is None

    for record, case in zip(records, cases):
        _, _, expected_src, expected_dst = case

        assert record.connection.src_ip == expected_src, (
            f"Record {record.record_id}: "
            f"Source IP mismatch — "
            f"expected {expected_src!r}, "
            f"got {record.connection.src_ip!r}"
        )

        assert record.connection.dst_ip == expected_dst, (
            f"Record {record.record_id}: "
            f"Destination IP mismatch — "
            f"expected {expected_dst!r}, "
            f"got {record.connection.dst_ip!r}"
        )

    # IPv4 and IPv4-mapped IPv6 remain distinct.
    mapped_record = records[3]

    assert (
        mapped_record.connection.src_ip
        != mapped_record.connection.dst_ip
    )


# Test 2: Normalisation idempotence
def test_normalisation_idempotence():
    records = [
        make_ip_record(
            "TEST:1",
            src_ip=EXPANDED_IPV6,
            dst_ip=SECOND_EXPANDED_IPV6,
        ),
        make_ip_record(
            "TEST:2",
            src_ip=MAPPED_IPV6,
            dst_ip=IPV4,
        ),
    ]

    normalise_ip_addresses(records)

    assert records[0].connection.src_ip == (
        CANONICAL_IPV6
    )

    assert records[0].connection.dst_ip == (
        SECOND_CANONICAL_IPV6
    )

    assert records[1].connection.src_ip == (
        CANONICAL_MAPPED_IPV6
    )

    first_result = deepcopy(records)

    for _ in range(3):
        normalise_ip_addresses(records)

        assert records == first_result


# Test 3: Identity and unrelated field preservation
def test_normalisation_preserves_record_identity():
    first = make_ip_record(
        "TEST:1",
        src_ip=EXPANDED_IPV6,
        dst_ip=SECOND_EXPANDED_IPV6,
        second=30,
    )

    second = make_ip_record(
        "TEST:2",
        src_ip=MAPPED_IPV6,
        dst_ip=IPV4,
        second=10,
    )

    records = [first, second]

    original_records = records.copy()

    original_connections = [
        record.connection
        for record in records
    ]

    expected_records = deepcopy(records)

    # Only the expected IP fields may change.
    expected_records[0].connection.src_ip = (
        CANONICAL_IPV6
    )

    expected_records[0].connection.dst_ip = (
        SECOND_CANONICAL_IPV6
    )

    expected_records[1].connection.src_ip = (
        CANONICAL_MAPPED_IPV6
    )

    normalise_ip_addresses(records)

    assert records == expected_records

    assert len(records) == len(
        original_records
    )

    for index, record in enumerate(records):
        assert record is original_records[index]

        assert record.connection is (
            original_connections[index]
        )


# Test 4: Empty input
def test_normalisation_empty_input():
    records = []

    result = normalise_ip_addresses(records)

    assert result is None
    assert records == []


# ========================================
# ELIGIBILITY INTEGRATION
# ========================================

# Test 5: Only eligible records are normalised
def test_only_eligible_records_normalised():
    valid = make_ip_record(
        "VALID:1",
        src_ip=EXPANDED_IPV6,
        dst_ip=SECOND_EXPANDED_IPV6,
        second=30,
    )

    warning = make_ip_record(
        "WARNING:1",
        src_ip=SECOND_EXPANDED_IPV6,
        dst_ip=EXPANDED_IPV6,
        second=10,
        validation_status="WARNING",
    )

    warning.connection.src_port = None

    invalid = make_ip_record(
        "INVALID:1",
        src_ip=EXPANDED_IPV6,
        dst_ip="not-an-ip",
        second=20,
        validation_status="INVALID",
    )

    failed = make_record(
        "FAILED:1",
        parsed=False,
    )

    records = [
        valid,
        invalid,
        failed,
        warning,
    ]

    valid_records = [valid]
    warning_records = [warning]

    original_references = records.copy()

    original_connections = [
        record.connection
        for record in records
    ]

    expected_records = deepcopy(records)

    expected_records[0].connection.src_ip = (
        CANONICAL_IPV6
    )

    expected_records[0].connection.dst_ip = (
        SECOND_CANONICAL_IPV6
    )

    expected_records[3].connection.src_ip = (
        SECOND_CANONICAL_IPV6
    )

    expected_records[3].connection.dst_ip = (
        CANONICAL_IPV6
    )

    eligible = prepare_eligible_records(
        records,
        valid_records,
        warning_records,
    )

    # Correct eligibility and chronological order.
    assert len(eligible) == 2
    assert eligible[0] is warning
    assert eligible[1] is valid

    # Only eligible IP fields may change.
    assert records == expected_records

    # Original record and connection identities.
    for index, record in enumerate(records):
        assert record is original_references[index]

        assert record.connection is (
            original_connections[index]
        )

    # Ineligible records remain untouched.
    assert invalid.connection.src_ip == (
        EXPANDED_IPV6
    )

    assert invalid.connection.dst_ip == (
        "not-an-ip"
    )

    assert failed.connection is None

    # Category lists retain their original objects.
    assert len(valid_records) == 1
    assert valid_records[0] is valid

    assert len(warning_records) == 1
    assert warning_records[0] is warning

    # Returned list is independent.
    assert eligible is not records
    assert eligible is not valid_records
    assert eligible is not warning_records


# ========================================
# CROSS-RULE INTEGRATION
# ========================================

# Test 6: Equivalent IPv6 source grouping
def test_normalised_frequency_source_grouping():
    first = make_ip_record(
        "TEST:1",
        src_ip=EXPANDED_IPV6,
        second=0,
    )

    second = make_ip_record(
        "TEST:2",
        src_ip=CANONICAL_IPV6,
        second=1,
    )

    records = [second, first]

    rule = HighConnectionFrequencyRule(
        connection_threshold=2,
        window_seconds=5,
        cooldown_seconds=5,
    )

    # Equivalent addresses initially have
    # different string representations.
    assert (
        first.connection.src_ip
        != second.connection.src_ip
    )

    eligible = prepare_eligible_records(
        records,
        records.copy(),
        [],
    )

    assert eligible[0] is first
    assert eligible[1] is second

    assert first.connection.src_ip == (
        CANONICAL_IPV6
    )

    assert second.connection.src_ip == (
        CANONICAL_IPV6
    )

    alerts = rule.detect(eligible)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.alert_id is None

    assert alert.rule_id == (
        "HIGH_CONNECTION_FREQUENCY"
    )

    assert alert.severity == "MEDIUM"

    assert alert.record_ids == [
        "TEST:1",
        "TEST:2",
    ]

    assert alert.first_seen == (
        first.connection.timestamp
    )

    # Original ingestion order is preserved.
    assert records[0] is second
    assert records[1] is first


# Test 7: Equivalent IPv6 destination counting
def test_normalised_destination_diversity():
    first = make_ip_record(
        "TEST:1",
        dst_ip=EXPANDED_IPV6,
        second=0,
    )

    second = make_ip_record(
        "TEST:2",
        dst_ip=CANONICAL_IPV6,
        second=1,
    )

    third = make_ip_record(
        "TEST:3",
        dst_ip=SECOND_EXPANDED_IPV6,
        second=2,
    )

    records = [third, first, second]

    rule = DestinationDiversityRule(
        diversity_threshold=2,
        window_seconds=5,
        cooldown_seconds=5,
    )

    eligible = prepare_eligible_records(
        records,
        records.copy(),
        [],
    )

    assert eligible[0] is first
    assert eligible[1] is second
    assert eligible[2] is third

    assert first.connection.dst_ip == (
        CANONICAL_IPV6
    )

    assert second.connection.dst_ip == (
        CANONICAL_IPV6
    )

    assert third.connection.dst_ip == (
        SECOND_CANONICAL_IPV6
    )

    # Two observations of the same destination
    # must not satisfy a diversity threshold of two.
    assert rule.detect(eligible[:2]) == []

    # Adding a genuinely distinct destination
    # must satisfy the threshold.
    alerts = rule.detect(eligible)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.alert_id is None

    assert alert.rule_id == (
        "DESTINATION_DIVERSITY"
    )

    assert alert.severity == "MEDIUM"

    assert alert.record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]

    assert alert.first_seen == (
        first.connection.timestamp
    )

    assert alert.message == (
        "High destination diversity detected "
        "from 192.0.2.10"
    )


# Test 8: Normalised observed IOC matching
def test_normalised_observed_ip_matching():
    source_match = make_ip_record(
        "TEST:1",
        src_ip=EXPANDED_IPV6,
        second=0,
    )

    destination_match = make_ip_record(
        "TEST:2",
        dst_ip=SECOND_EXPANDED_IPV6,
        second=1,
    )

    nonmatching = make_ip_record(
        "TEST:3",
        src_ip=MAPPED_IPV6,
        second=2,
    )

    records = [
        destination_match,
        nonmatching,
        source_match,
    ]

    rule = KnownMaliciousIPRule({
        CANONICAL_IPV6,
        SECOND_CANONICAL_IPV6,
        IPV4,
    })

    eligible = prepare_eligible_records(
        records,
        records.copy(),
        [],
    )

    assert source_match.connection.src_ip == (
        CANONICAL_IPV6
    )

    assert destination_match.connection.dst_ip == (
        SECOND_CANONICAL_IPV6
    )

    assert nonmatching.connection.src_ip == (
        CANONICAL_MAPPED_IPV6
    )

    alerts = rule.detect(eligible)

    assert len(alerts) == 2

    expected = (
        (
            source_match,
            "source",
            CANONICAL_IPV6,
        ),
        (
            destination_match,
            "destination",
            SECOND_CANONICAL_IPV6,
        ),
    )

    for alert, expectation in zip(
        alerts,
        expected,
    ):
        record, endpoint, expected_ip = expectation

        assert alert.alert_id is None

        assert alert.rule_id == (
            "KNOWN_MALICIOUS_IP"
        )

        assert alert.severity == "HIGH"

        assert alert.record_ids == [
            record.record_id
        ]

        assert alert.first_seen == (
            record.connection.timestamp
        )

        assert alert.message == (
            f"Threat intelligence match: "
            f"{endpoint} IP {expected_ip}"
        )

    assert all(
        "TEST:3" not in alert.record_ids
        for alert in alerts
    )


# ========================================
# TEST RUNNER
# ========================================

if __name__ == "__main__":
    run_tests(globals())