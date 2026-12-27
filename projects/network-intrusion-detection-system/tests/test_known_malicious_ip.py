import warnings

from copy import deepcopy

from rules.known_malicious_ip import KnownMaliciousIPRule
from tests.fixtures import make_record
from tests.exception_assertions import assert_raises
from tests.runner import run_tests


RULE_ID = "KNOWN_MALICIOUS_IP"

MALICIOUS_IPV4 = "192.0.2.100"
SECOND_MALICIOUS_IPV4 = "198.51.100.100"

MALICIOUS_IPV6 = "2001:db8::100"
EXPANDED_IPV6 = "2001:0DB8:0000:0000:0000:0000:0000:0100"

BENIGN_SOURCE = "192.0.2.10"
BENIGN_DESTINATION = "198.51.100.10"


# ========================================
# TEST HELPERS
# ========================================

def make_ip_record(
    record_id="TEST:1",
    src_ip=BENIGN_SOURCE,
    dst_ip=BENIGN_DESTINATION,
    protocol="TCP",
):
    record = make_record(record_id)

    connection = record.connection

    connection.src_ip = src_ip
    connection.dst_ip = dst_ip
    connection.protocol = protocol

    if protocol == "UDP":
        connection.connection_state = "N/A"

    elif protocol == "ICMP":
        connection.src_port = None
        connection.dst_port = None
        connection.connection_state = "N/A"

    return record


def assert_ip_alert(alert, record, endpoint):
    assert endpoint in {"source", "destination"}

    connection = record.connection

    expected_ip = (
        connection.src_ip
        if endpoint == "source"
        else connection.dst_ip
    )

    assert alert.alert_id is None
    assert alert.rule_id == RULE_ID
    assert alert.severity == "HIGH"

    assert alert.record_ids == [
        record.record_id
    ]

    assert alert.first_seen == connection.timestamp

    assert alert.message == (
        f"Threat intelligence match: "
        f"{endpoint} IP {expected_ip}"
    )


# ========================================
# RULE IDENTITY
# ========================================

# Test 1: Rule identity
def test_rule_identity():
    rule = KnownMaliciousIPRule({
        MALICIOUS_IPV4
    })

    assert rule.rule_id == RULE_ID

    assert rule.rule_name == (
        "Known malicious IP detected"
    )


# ========================================
# CONSTRUCTOR VALIDATION
# ========================================

# Test 2: Invalid container types
def test_invalid_container_type():
    invalid_inputs = (
        None,
        MALICIOUS_IPV4,
        [MALICIOUS_IPV4],
        (MALICIOUS_IPV4,),
        {"ip": MALICIOUS_IPV4},
        frozenset({MALICIOUS_IPV4}),
    )

    for invalid in invalid_inputs:
        error = assert_raises(
            TypeError,
            KnownMaliciousIPRule,
            invalid,
        )

        assert str(error) == (
            "Malicious IPs is not a set"
        )


# Test 3: Empty IOC set
def test_empty_malicious_ip_set():
    error = assert_raises(
        ValueError,
        KnownMaliciousIPRule,
        set(),
    )

    assert str(error) == (
        "No valid malicious IPs supplied"
    )


# Test 4: All supplied IOCs invalid
def test_all_invalid_malicious_ips():
    invalid_ips = {
        "not-an-ip",
        "999.999.999.999",
        123,
    }

    with warnings.catch_warnings(
        record=True
    ) as captured:
        warnings.simplefilter("always")

        error = assert_raises(
            ValueError,
            KnownMaliciousIPRule,
            invalid_ips,
        )

    assert str(error) == (
        "No valid malicious IPs supplied"
    )

    assert len(captured) == 3

    assert all(
        warning.category is UserWarning
        for warning in captured
    )

    messages = {
        str(warning.message)
        for warning in captured
    }

    assert messages == {
        "Malicious IP not-an-ip is not a valid IP address",
        "Malicious IP 999.999.999.999 is not a valid IP address",
        "Malicious IP 123 is not a string",
    }


# Test 5: Partially valid IOC configuration
def test_partially_valid_malicious_ips():
    supplied_ips = {
        MALICIOUS_IPV4,
        MALICIOUS_IPV6,
        "invalid-address",
        123,
    }

    original_ips = supplied_ips.copy()

    with warnings.catch_warnings(
        record=True
    ) as captured:
        warnings.simplefilter("always")

        rule = KnownMaliciousIPRule(
            supplied_ips
        )

    assert supplied_ips == original_ips
    assert len(captured) == 2

    assert all(
        warning.category is UserWarning
        for warning in captured
    )

    assert {
        str(warning.message)
        for warning in captured
    } == {
        "Malicious IP invalid-address is not a valid IP address",
        "Malicious IP 123 is not a string",
    }

    ipv4_record = make_ip_record(
        "TEST:1",
        src_ip=MALICIOUS_IPV4,
    )

    ipv6_record = make_ip_record(
        "TEST:2",
        dst_ip=MALICIOUS_IPV6,
    )

    benign_record = make_ip_record(
        "TEST:3"
    )

    alerts = rule.detect([
        ipv4_record,
        ipv6_record,
        benign_record,
    ])

    assert len(alerts) == 2

    assert_ip_alert(
        alerts[0],
        ipv4_record,
        "source",
    )

    assert_ip_alert(
        alerts[1],
        ipv6_record,
        "destination",
    )


# ========================================
# NORMALISATION AND CONFIGURATION ISOLATION
# ========================================

# Test 6: Configured IOC normalisation
def test_configured_ip_normalisation():
    supplied_ips = {
        EXPANDED_IPV6,
    }

    original_ips = supplied_ips.copy()

    rule = KnownMaliciousIPRule(
        supplied_ips
    )

    record = make_ip_record(
        src_ip=MALICIOUS_IPV6,
    )

    alerts = rule.detect([record])

    assert len(alerts) == 1

    assert_ip_alert(
        alerts[0],
        record,
        "source",
    )

    assert supplied_ips == original_ips


# Test 7: Configuration isolation
def test_configuration_isolation():
    supplied_ips = {
        MALICIOUS_IPV4
    }

    first_rule = KnownMaliciousIPRule(
        supplied_ips
    )

    supplied_ips.clear()
    supplied_ips.add(
        SECOND_MALICIOUS_IPV4
    )

    second_rule = KnownMaliciousIPRule(
        supplied_ips
    )

    first_record = make_ip_record(
        "TEST:1",
        src_ip=MALICIOUS_IPV4,
    )

    second_record = make_ip_record(
        "TEST:2",
        src_ip=SECOND_MALICIOUS_IPV4,
    )

    records = [
        first_record,
        second_record,
    ]

    first_alerts = first_rule.detect(
        records
    )

    second_alerts = second_rule.detect(
        records
    )

    assert len(first_alerts) == 1
    assert len(second_alerts) == 1

    assert_ip_alert(
        first_alerts[0],
        first_record,
        "source",
    )

    assert_ip_alert(
        second_alerts[0],
        second_record,
        "source",
    )


# ========================================
# DETECTION BEHAVIOUR
# ========================================

# Test 8: Source IP matching
def test_source_ip_match():
    rule = KnownMaliciousIPRule({
        MALICIOUS_IPV4
    })

    for protocol in ("TCP", "UDP", "ICMP"):
        record = make_ip_record(
            src_ip=MALICIOUS_IPV4,
            protocol=protocol,
        )

        alerts = rule.detect([record])

        assert len(alerts) == 1

        assert_ip_alert(
            alerts[0],
            record,
            "source",
        )


# Test 9: Destination IP matching
def test_destination_ip_match():
    rule = KnownMaliciousIPRule({
        MALICIOUS_IPV4
    })

    for protocol in ("TCP", "UDP", "ICMP"):
        record = make_ip_record(
            dst_ip=MALICIOUS_IPV4,
            protocol=protocol,
        )

        alerts = rule.detect([record])

        assert len(alerts) == 1

        assert_ip_alert(
            alerts[0],
            record,
            "destination",
        )


# Test 10: Both endpoints match
def test_both_endpoints_match():
    rule = KnownMaliciousIPRule({
        MALICIOUS_IPV4,
        SECOND_MALICIOUS_IPV4,
    })

    for destination in (
        SECOND_MALICIOUS_IPV4,
        MALICIOUS_IPV4,
    ):
        record = make_ip_record(
            src_ip=MALICIOUS_IPV4,
            dst_ip=destination,
        )

        alerts = rule.detect([record])

        assert len(alerts) == 2

        assert_ip_alert(
            alerts[0],
            record,
            "source",
        )

        assert_ip_alert(
            alerts[1],
            record,
            "destination",
        )

        assert alerts[0] is not alerts[1]

        assert (
            alerts[0].record_ids
            is not alerts[1].record_ids
        )


# Test 11: No matching IP
def test_no_matching_ip():
    rule = KnownMaliciousIPRule({
        MALICIOUS_IPV4,
        MALICIOUS_IPV6,
    })

    records = [
        make_ip_record(
            "TEST:1",
            src_ip="192.0.2.101",
            dst_ip="192.0.2.99",
        ),
        make_ip_record(
            "TEST:2",
            src_ip="2001:db8::101",
            dst_ip="2001:db8::99",
        ),
        make_ip_record(
            "TEST:3",
            src_ip="::ffff:c000:264",
        ),
        make_ip_record(
            "TEST:4",
            protocol="ICMP",
        ),
    ]

    assert rule.detect(records) == []


# Test 12: Empty and missing connection inputs
def test_empty_and_missing_connection_inputs():
    rule = KnownMaliciousIPRule({
        MALICIOUS_IPV4
    })

    missing = make_record(
        "MISSING:1",
        parsed=False,
    )

    matching = make_ip_record(
        "MATCH:1",
        src_ip=MALICIOUS_IPV4,
    )

    assert rule.detect([]) == []

    assert rule.detect([
        missing
    ]) == []

    alerts = rule.detect([
        missing,
        matching,
    ])

    assert len(alerts) == 1

    assert_ip_alert(
        alerts[0],
        matching,
        "source",
    )


# ========================================
# INPUT PRESERVATION AND STATELESSNESS
# ========================================

# Test 13: Input preservation
def test_input_preservation():
    rule = KnownMaliciousIPRule({
        MALICIOUS_IPV4,
        MALICIOUS_IPV6,
    })

    records = [
        make_ip_record(
            "TEST:1",
            src_ip=MALICIOUS_IPV4,
        ),
        make_ip_record(
            "TEST:2",
            dst_ip=MALICIOUS_IPV6,
        ),
        make_ip_record(
            "TEST:3"
        ),
        make_record(
            "TEST:4",
            parsed=False,
        ),
    ]

    original_values = deepcopy(records)
    original_references = records.copy()

    original_connections = [
        record.connection
        for record in records
    ]

    alerts = rule.detect(records)

    assert len(alerts) == 2

    assert records == original_values

    assert len(records) == len(
        original_references
    )

    for index, record in enumerate(records):
        assert record is (
            original_references[index]
        )

        assert record.connection is (
            original_connections[index]
        )


# Test 14: Repeated detection and state isolation
def test_repeated_detection():
    rule = KnownMaliciousIPRule({
        MALICIOUS_IPV4
    })

    first_record = make_ip_record(
        "TEST:1",
        src_ip=MALICIOUS_IPV4,
    )

    second_record = make_ip_record(
        "TEST:2",
        dst_ip=MALICIOUS_IPV4,
    )

    records = [
        first_record,
        second_record,
    ]

    first_alerts = rule.detect(records)

    assert len(first_alerts) == 2

    assert_ip_alert(
        first_alerts[0],
        first_record,
        "source",
    )

    assert_ip_alert(
        first_alerts[1],
        second_record,
        "destination",
    )

    assert rule.detect([]) == []

    assert rule.detect([
        make_ip_record("BENIGN:1")
    ]) == []

    second_alerts = rule.detect(records)

    assert second_alerts == first_alerts
    assert second_alerts is not first_alerts

    for first, second in zip(
        first_alerts,
        second_alerts,
    ):
        assert first is not second

        assert (
            first.record_ids
            is not second.record_ids
        )

    # Modifying an earlier alert must not
    # affect subsequent detection results.
    first_alerts[0].record_ids.append(
        "MODIFIED"
    )

    third_alerts = rule.detect(records)

    assert len(third_alerts) == 2

    assert_ip_alert(
        third_alerts[0],
        first_record,
        "source",
    )

    assert_ip_alert(
        third_alerts[1],
        second_record,
        "destination",
    )

    assert third_alerts == second_alerts


# ========================================
# TEST RUNNER
# ========================================

if __name__ == "__main__":
    run_tests(globals())