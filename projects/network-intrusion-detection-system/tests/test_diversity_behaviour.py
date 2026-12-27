from datetime import datetime, timedelta, timezone
from copy import deepcopy

from rules.destination_diversity import DestinationDiversityRule
from models import Alert
from tests.fixtures import make_record
from tests.runner import run_tests


BASE_TIMESTAMP = datetime(
    2026, 1, 1, 12, 0,
    tzinfo=timezone.utc,
)

SOURCE_A = "192.168.1.10"
SOURCE_B = "192.168.1.20"
SOURCE_C = "192.168.1.30"

DESTINATION_A = "192.0.2.10"
DESTINATION_B = "192.0.2.20"
DESTINATION_C = "192.0.2.30"
DESTINATION_D = "192.0.2.40"
DESTINATION_E = "192.0.2.50"

RULE_ID = "DESTINATION_DIVERSITY"

def make_observation(
    record_id,
    destination=DESTINATION_A,
    offset_seconds=0,
    src_ip=SOURCE_A,
):
    record = make_record(record_id)

    record.connection.timestamp = (
        BASE_TIMESTAMP
        + timedelta(seconds=offset_seconds)
    )

    record.connection.src_ip = src_ip
    record.connection.dst_ip = destination

    return record


def make_destination_observations(
    destinations,
    interval_seconds=0,
    src_ip=SOURCE_A,
):
    return [
        make_observation(
            record_id=f"TEST:{index + 1}",
            destination=destination,
            offset_seconds=index * interval_seconds,
            src_ip=src_ip,
        )
        for index, destination in enumerate(destinations)
    ]


def execute_diversity_rule(
    records,
    threshold=3,
    window=10,
    cooldown=0,
):
    rule = DestinationDiversityRule(
        diversity_threshold=threshold,
        window_seconds=window,
        cooldown_seconds=cooldown,
    )

    return rule.detect(records)


def get_trigger_record_ids(alerts):
    return [
        alert.record_ids[-1]
        for alert in alerts
    ]

def make_timed_destination_observations(
    observations,
    src_ip=SOURCE_A,
):
    return [
        make_observation(
            record_id=f"TEST:{index + 1}",
            destination=destination,
            offset_seconds=offset_seconds,
            src_ip=src_ip,
        )
        for index, (offset_seconds, destination)
        in enumerate(observations)
    ]

def make_multi_source_observations(observations):
    return [
        make_observation(
            record_id=f"TEST:{index + 1}",
            destination=destination,
            offset_seconds=offset_seconds,
            src_ip=source,
        )
        for index, (offset_seconds, source, destination)
        in enumerate(observations)
    ]


def get_alert_sources(alerts, records):
    records_by_id = {
        record.record_id: record
        for record in records
    }

    sources = []

    for alert in alerts:
        evidence_sources = {
            records_by_id[record_id].connection.src_ip
            for record_id in alert.record_ids
        }

        assert len(evidence_sources) == 1, (
            "Alert contains evidence from multiple sources"
        )

        sources.append(next(iter(evidence_sources)))

    return sources

def get_alert_trigger_offsets(alerts, records):
    records_by_id = {
        record.record_id: record
        for record in records
    }

    return [
        (
            records_by_id[
                alert.record_ids[-1]
            ].connection.timestamp
            - BASE_TIMESTAMP
        ).total_seconds()
        for alert in alerts
    ]

def assert_diversity_alert_contract(
    alert,
    records,
    expected_record_ids,
):
    assert isinstance(alert, Alert)

    assert alert.alert_id is None
    assert alert.rule_id == RULE_ID
    assert alert.severity == "MEDIUM"

    assert isinstance(alert.record_ids, list)
    assert alert.record_ids == expected_record_ids
    assert len(alert.record_ids) > 0

    assert len(alert.record_ids) == len(
        set(alert.record_ids)
    )

    records_by_id = {
        record.record_id: record
        for record in records
    }

    evidence = [
        records_by_id[record_id]
        for record_id in alert.record_ids
    ]

    sources = {
        record.connection.src_ip
        for record in evidence
    }

    assert len(sources) == 1

    source = next(iter(sources))

    timestamps = [
        record.connection.timestamp
        for record in evidence
    ]

    assert timestamps == sorted(timestamps)

    assert alert.first_seen == min(timestamps)

    assert alert.message == (
        f"High destination diversity detected from {source}"
    )

def test_diversity_one_below_threshold():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert alerts == []


def test_diversity_exact_threshold():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert len(alerts) == 1

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
    ]

    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]


def test_diversity_one_above_threshold():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
        DESTINATION_D,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        cooldown=0,
    )

    assert len(alerts) == 2

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
        "TEST:4",
    ]


def test_diversity_multiple_above_threshold():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
        DESTINATION_D,
        DESTINATION_E,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        cooldown=0,
    )

    assert len(alerts) == 3

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]


def test_diversity_threshold_greater_than_input():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
        DESTINATION_D,
        DESTINATION_E,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=6,
    )

    assert alerts == []

def test_many_observations_single_destination():
    records = make_destination_observations(
        [DESTINATION_A] * 100
    )

    alerts = execute_diversity_rule(
        records,
        threshold=2,
    )

    assert alerts == []


def test_many_observations_two_destinations():
    records = make_destination_observations(
        [DESTINATION_A, DESTINATION_B] * 25
    )

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert alerts == []


def test_consecutive_repeated_destinations():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_B,
        DESTINATION_C,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert len(alerts) == 1

    assert get_trigger_record_ids(alerts) == [
        "TEST:5",
    ]


def test_nonconsecutive_repeated_destinations():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert len(alerts) == 1

    assert get_trigger_record_ids(alerts) == [
        "TEST:5",
    ]


def test_repeated_destination_after_threshold():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
        DESTINATION_A,
        DESTINATION_B,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        cooldown=0,
    )

    assert len(alerts) == 3

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]

def test_diversity_threshold_one():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_A,
        DESTINATION_A,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=1,
    )

    assert len(alerts) == 3

    assert get_trigger_record_ids(alerts) == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]


def test_diversity_threshold_two():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_B,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=2,
    )

    assert len(alerts) == 2

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
        "TEST:4",
    ]


def test_diversity_threshold_five():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_B,
        DESTINATION_C,
        DESTINATION_D,
        DESTINATION_E,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=5,
    )

    assert len(alerts) == 1

    assert get_trigger_record_ids(alerts) == [
        "TEST:7",
    ]


def test_diversity_threshold_configuration_matrix():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_B,
        DESTINATION_C,
        DESTINATION_D,
        DESTINATION_E,
    ])

    expected = {
        1: [
            "TEST:1", "TEST:2", "TEST:3",
            "TEST:4", "TEST:5", "TEST:6",
            "TEST:7",
        ],
        2: [
            "TEST:3", "TEST:4", "TEST:5",
            "TEST:6", "TEST:7",
        ],
        3: [
            "TEST:5", "TEST:6", "TEST:7",
        ],
        4: [
            "TEST:6", "TEST:7",
        ],
        5: [
            "TEST:7",
        ],
        6: [],
    }

    for threshold, expected_ids in expected.items():
        alerts = execute_diversity_rule(
            records,
            threshold=threshold,
        )

        assert get_trigger_record_ids(alerts) == (
            expected_ids
        ), f"Unexpected outcome for threshold {threshold}"

def test_repeated_destinations_preserved_in_evidence():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]

    assert alerts[0].rule_id == RULE_ID
    assert alerts[0].severity == "MEDIUM"
    assert alerts[0].alert_id is None


def test_diversity_evidence_grows_above_threshold():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
        DESTINATION_A,
        DESTINATION_D,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        cooldown=0,
    )

    assert len(alerts) == 3

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        [
            "TEST:1",
            "TEST:2",
            "TEST:3",
        ],
        [
            "TEST:1",
            "TEST:2",
            "TEST:3",
            "TEST:4",
        ],
        [
            "TEST:1",
            "TEST:2",
            "TEST:3",
            "TEST:4",
            "TEST:5",
        ],
    ]


def test_destination_order_changes_crossing_position():
    first_records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
        DESTINATION_A,
        DESTINATION_B,
    ])

    second_records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_B,
        DESTINATION_C,
    ])

    first_alerts = execute_diversity_rule(
        first_records,
        threshold=3,
    )

    second_alerts = execute_diversity_rule(
        second_records,
        threshold=3,
    )

    assert get_trigger_record_ids(first_alerts) == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]

    assert get_trigger_record_ids(second_alerts) == [
        "TEST:5",
    ]


def test_diversity_first_seen_with_repeated_destinations():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_C,
        ],
        interval_seconds=1,
    )

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
    )

    assert len(alerts) == 1

    assert alerts[0].first_seen == BASE_TIMESTAMP

    assert get_trigger_record_ids(alerts) == [
        "TEST:4",
    ]

    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
        "TEST:4",
    ]


def test_distinct_destinations_across_protocols():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
    ])

    udp = records[1].connection
    udp.protocol = "UDP"
    udp.dst_port = 53
    udp.connection_state = "N/A"

    icmp = records[2].connection
    icmp.protocol = "ICMP"
    icmp.src_port = None
    icmp.dst_port = None
    icmp.connection_state = "N/A"

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]


def test_same_destination_across_protocols_counts_once():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_A,
        DESTINATION_A,
    ])

    udp = records[1].connection
    udp.protocol = "UDP"
    udp.dst_port = 53
    udp.connection_state = "N/A"

    icmp = records[2].connection
    icmp.protocol = "ICMP"
    icmp.src_port = None
    icmp.dst_port = None
    icmp.connection_state = "N/A"

    alerts = execute_diversity_rule(
        records,
        threshold=2,
    )

    assert alerts == []

def test_diversity_observation_inside_window():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_B),
        (4, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]


def test_diversity_exact_window_boundary():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_B),
        (5, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]

    assert alerts[0].first_seen == BASE_TIMESTAMP


def test_diversity_outside_window_boundary():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_B),
        (6, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert alerts == []


def test_diversity_one_microsecond_inside_boundary():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_B),
        (4.999999, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]


def test_diversity_one_microsecond_outside_boundary():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_B),
        (5.000001, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert alerts == []


def test_diversity_fractional_window_inside():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (0.5, DESTINATION_B),
        (1.0, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=1.5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]


def test_diversity_fractional_window_exact_boundary():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (0.5, DESTINATION_B),
        (1.5, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=1.5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]


def test_diversity_fractional_window_outside_boundary():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (0.5, DESTINATION_B),
        (1.500001, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=1.5,
    )

    assert alerts == []


def test_diversity_subsecond_window():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (0.25, DESTINATION_B),
        (0.5, DESTINATION_C),
        (0.75, DESTINATION_D),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=0.5,
    )

    assert len(alerts) == 2

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:2", "TEST:3"],
        ["TEST:2", "TEST:3", "TEST:4"],
    ]

    assert [
        alert.first_seen
        for alert in alerts
    ] == [
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + timedelta(seconds=0.25),
    ]


def test_diversity_single_observation_expiry():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_B),
        (4, DESTINATION_C),
        (6, DESTINATION_D),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 2

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:2", "TEST:3"],
        ["TEST:2", "TEST:3", "TEST:4"],
    ]


def test_diversity_multiple_observations_expire():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (4, DESTINATION_C),
        (7, DESTINATION_D),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=2,
        window=5,
    )

    assert len(alerts) == 3

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:2"],
        ["TEST:1", "TEST:2", "TEST:3"],
        ["TEST:3", "TEST:4"],
    ]


def test_diversity_all_previous_observations_expire():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (20, DESTINATION_D),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
    ]


def test_diversity_long_gap_rebuilds_window():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (20, DESTINATION_A),
        (21, DESTINATION_D),
        (22, DESTINATION_E),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 2

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:2", "TEST:3"],
        ["TEST:4", "TEST:5", "TEST:6"],
    ]

    assert alerts[1].first_seen == (
        BASE_TIMESTAMP + timedelta(seconds=20)
    )


def test_diversity_sparse_observations_never_reach_threshold():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (10, DESTINATION_B),
        (20, DESTINATION_C),
        (30, DESTINATION_D),
        (40, DESTINATION_E),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=2,
        window=5,
    )

    assert alerts == []


def test_diversity_eligibility_lost_after_expiry():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (8, DESTINATION_D),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
    ]


def test_diversity_eligibility_restored_after_expiry():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (8, DESTINATION_A),
        (9, DESTINATION_B),
        (10, DESTINATION_D),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
        "TEST:6",
    ]

    assert alerts[1].record_ids == [
        "TEST:4",
        "TEST:5",
        "TEST:6",
    ]


def test_diversity_eligibility_maintained_during_expiry():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_B),
        (4, DESTINATION_C),
        (6, DESTINATION_D),
        (8, DESTINATION_E),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:2", "TEST:3"],
        ["TEST:2", "TEST:3", "TEST:4"],
        ["TEST:3", "TEST:4", "TEST:5"],
    ]


def test_diversity_first_seen_advances_with_window():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_B),
        (4, DESTINATION_C),
        (6, DESTINATION_D),
        (8, DESTINATION_E),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 3

    assert [
        alert.first_seen
        for alert in alerts
    ] == [
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + timedelta(seconds=2),
        BASE_TIMESTAMP + timedelta(seconds=4),
    ]

    assert [
        alert.record_ids[0]
        for alert in alerts
    ] == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]


def test_diversity_window_configuration_matrix():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_B),
        (4, DESTINATION_C),
        (6, DESTINATION_D),
        (8, DESTINATION_E),
    ])

    expected = {
        1: [],
        2: [],
        3: [],
        4: ["TEST:3", "TEST:4", "TEST:5"],
        5: ["TEST:3", "TEST:4", "TEST:5"],
        8: ["TEST:3", "TEST:4", "TEST:5"],
    }

    for window, expected_ids in expected.items():
        alerts = execute_diversity_rule(
            records,
            threshold=3,
            window=window,
        )

        assert get_trigger_record_ids(alerts) == (
            expected_ids
        ), f"Unexpected outcome for window {window}"

    short_window_alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=4,
    )

    long_window_alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=8,
    )

    assert short_window_alerts[-1].record_ids == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]

    assert long_window_alerts[-1].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]


def test_diversity_window_across_midnight():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_B),
        (4, DESTINATION_C),
        (6, DESTINATION_D),
    ])

    start_timestamp = datetime(
        2026, 1, 1, 23, 59, 58,
        tzinfo=timezone.utc,
    )

    for record in records:
        offset = (
            record.connection.timestamp
            - BASE_TIMESTAMP
        )

        record.connection.timestamp = (
            start_timestamp + offset
        )

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=4,
    )

    assert len(alerts) == 2

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:2", "TEST:3"],
        ["TEST:2", "TEST:3", "TEST:4"],
    ]

    assert [
        alert.first_seen
        for alert in alerts
    ] == [
        start_timestamp,
        datetime(
            2026, 1, 2, 0, 0, 0,
            tzinfo=timezone.utc,
        ),
    ]


def test_partial_expiry_preserves_destination():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_A),
        (3, DESTINATION_B),
        (6, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:2",
        "TEST:3",
        "TEST:4",
    ]


def test_partial_expiry_of_multiple_occurrences():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (3, DESTINATION_A),
        (4, DESTINATION_B),
        (7, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]


def test_partial_expiry_preserves_multiple_destinations():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (3, DESTINATION_A),
        (4, DESTINATION_B),
        (7, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]


def test_partial_expiry_retains_boundary_occurrence():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_A),
        (4, DESTINATION_B),
        (7, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:2",
        "TEST:3",
        "TEST:4",
    ]

    assert alerts[0].first_seen == (
        BASE_TIMESTAMP + timedelta(seconds=2)
    )


def test_partial_expiry_preserves_existing_eligibility():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (2, DESTINATION_A),
        (3, DESTINATION_B),
        (4, DESTINATION_C),
        (6, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_trigger_record_ids(alerts) == [
        "TEST:4",
        "TEST:5",
    ]

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:2", "TEST:3", "TEST:4"],
        ["TEST:2", "TEST:3", "TEST:4", "TEST:5"],
    ]


def test_final_occurrence_expiry_removes_destination():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (3, DESTINATION_B),
        (7, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert alerts == []


def test_zero_count_destination_does_not_contribute():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (8, DESTINATION_B),
        (9, DESTINATION_B),
        (10, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert alerts == []


def test_final_occurrence_expiry_removes_eligibility():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (2, DESTINATION_B),
        (3, DESTINATION_C),
        (7, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_trigger_record_ids(alerts) == [
        "TEST:4",
    ]

    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
        "TEST:4",
    ]


def test_multiple_destinations_reach_zero_count():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (2, DESTINATION_B),
        (3, DESTINATION_B),
        (4, DESTINATION_C),
        (9, DESTINATION_D),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_trigger_record_ids(alerts) == [
        "TEST:5",
    ]


def test_sequential_expiry_of_final_occurrences():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (2, DESTINATION_B),
        (3, DESTINATION_C),
        (6, DESTINATION_C),
        (7, DESTINATION_C),
        (8, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=2,
        window=5,
    )

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
        "TEST:6",
    ]

    assert alerts[-1].record_ids == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
        "TEST:6",
    ]


def test_expired_destination_reappears():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (8, DESTINATION_B),
        (9, DESTINATION_A),
        (10, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]


def test_reappearing_destination_does_not_restore_old_count():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (10, DESTINATION_A),
        (16, DESTINATION_B),
        (17, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert alerts == []


def test_multiple_expired_destinations_reappear():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (10, DESTINATION_A),
        (11, DESTINATION_B),
        (12, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
        "TEST:6",
    ]

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:2", "TEST:3"],
        ["TEST:4", "TEST:5", "TEST:6"],
    ]


def test_repeated_destination_expiry_reappearance_cycles():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (2, DESTINATION_B),
        (10, DESTINATION_A),
        (11, DESTINATION_A),
        (12, DESTINATION_B),
        (20, DESTINATION_A),
        (21, DESTINATION_A),
        (22, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=2,
        window=5,
    )

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
        "TEST:6",
        "TEST:9",
    ]

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:2", "TEST:3"],
        ["TEST:4", "TEST:5", "TEST:6"],
        ["TEST:7", "TEST:8", "TEST:9"],
    ]


def test_new_occurrence_survives_old_occurrence_expiry():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (3, DESTINATION_B),
        (6, DESTINATION_A),
        (7, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:2",
        "TEST:3",
        "TEST:4",
    ]


def test_new_occurrence_survives_multiple_old_expirations():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (3, DESTINATION_B),
        (7, DESTINATION_A),
        (8, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]


def test_arrival_and_expiry_preserve_exact_distinct_count():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (2, DESTINATION_B),
        (3, DESTINATION_C),
        (7, DESTINATION_A),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_trigger_record_ids(alerts) == [
        "TEST:4",
        "TEST:5",
    ]

    assert alerts[-1].record_ids == [
        "TEST:3",
        "TEST:4",
        "TEST:5",
    ]

    assert alerts[-1].first_seen == (
        BASE_TIMESTAMP + timedelta(seconds=2)
    )


def test_combined_counter_transition_matrix():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (2, DESTINATION_B),
        (3, DESTINATION_C),
        (5, DESTINATION_B),
        (6, DESTINATION_D),
        (7, DESTINATION_A),
        (9, DESTINATION_C),
        (12, DESTINATION_E),
    ])

    expected = {
        1: [
            "TEST:1", "TEST:2", "TEST:3",
            "TEST:4", "TEST:5", "TEST:6",
            "TEST:7", "TEST:8", "TEST:9",
        ],
        2: [
            "TEST:3", "TEST:4", "TEST:5",
            "TEST:6", "TEST:7", "TEST:8",
            "TEST:9",
        ],
        3: [
            "TEST:4", "TEST:5", "TEST:6",
            "TEST:7", "TEST:8",
        ],
        4: [
            "TEST:7", "TEST:8",
        ],
        5: [],
    }

    for threshold, expected_ids in expected.items():
        alerts = execute_diversity_rule(
            records,
            threshold=threshold,
            window=4,
        )

        assert get_trigger_record_ids(alerts) == (
            expected_ids
        ), f"Incorrect counter outcome at threshold {threshold}"


def test_combined_counter_evidence_membership():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (2, DESTINATION_B),
        (3, DESTINATION_C),
        (5, DESTINATION_B),
        (6, DESTINATION_D),
        (7, DESTINATION_A),
        (9, DESTINATION_C),
        (12, DESTINATION_E),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=4,
    )

    assert len(alerts) == 5

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:2", "TEST:3", "TEST:4"],
        ["TEST:2", "TEST:3", "TEST:4", "TEST:5"],
        ["TEST:3", "TEST:4", "TEST:5", "TEST:6"],
        ["TEST:4", "TEST:5", "TEST:6", "TEST:7"],
        ["TEST:5", "TEST:6", "TEST:7", "TEST:8"],
    ]

    assert [
        alert.first_seen
        for alert in alerts
    ] == [
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + timedelta(seconds=1),
        BASE_TIMESTAMP + timedelta(seconds=2),
        BASE_TIMESTAMP + timedelta(seconds=3),
        BASE_TIMESTAMP + timedelta(seconds=5),
    ]


def test_counter_consistency_against_independent_reference():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (2, DESTINATION_B),
        (3, DESTINATION_C),
        (5, DESTINATION_B),
        (6, DESTINATION_D),
        (7, DESTINATION_A),
        (9, DESTINATION_C),
        (12, DESTINATION_E),
    ])

    for window in (1, 2, 4, 5, 10):
        for threshold in range(1, 6):

            expected_evidence = []
            expected_first_seen = []

            for index, current_record in enumerate(records):

                current_timestamp = (
                    current_record.connection.timestamp
                )

                window_start = (
                    current_timestamp
                    - timedelta(seconds=window)
                )

                active_records = [
                    record
                    for record in records[:index + 1]
                    if (
                        window_start
                        <= record.connection.timestamp
                        <= current_timestamp
                    )
                ]

                distinct_destinations = {
                    record.connection.dst_ip
                    for record in active_records
                }

                if len(distinct_destinations) >= threshold:

                    expected_evidence.append([
                        record.record_id
                        for record in active_records
                    ])

                    expected_first_seen.append(
                        active_records[0].connection.timestamp
                    )

            alerts = execute_diversity_rule(
                records,
                threshold=threshold,
                window=window,
                cooldown=0,
            )

            assert [
                alert.record_ids
                for alert in alerts
            ] == expected_evidence, (
                f"Evidence mismatch: "
                f"window={window}, threshold={threshold}"
            )

            assert [
                alert.first_seen
                for alert in alerts
            ] == expected_first_seen, (
                f"Timestamp mismatch: "
                f"window={window}, threshold={threshold}"
            )

def test_diversity_sources_do_not_combine_destinations():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_B),
        (2, SOURCE_C, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert alerts == []


def test_diversity_two_sources_independently_below_threshold():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_C),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_D),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert alerts == []


def test_diversity_only_first_source_reaches_threshold():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_D),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_E),
        (4, SOURCE_A, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert len(alerts) == 1

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
    ]

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:3", "TEST:5",
    ]


def test_diversity_only_second_source_reaches_threshold():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_B),
        (4, SOURCE_B, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert len(alerts) == 1

    assert get_alert_sources(alerts, records) == [
        SOURCE_B,
    ]

    assert alerts[0].record_ids == [
        "TEST:2", "TEST:4", "TEST:5",
    ]


def test_diversity_both_sources_reach_threshold():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_B),
        (4, SOURCE_A, DESTINATION_C),
        (5, SOURCE_B, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
        SOURCE_B,
    ]

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:3", "TEST:5"],
        ["TEST:2", "TEST:4", "TEST:6"],
    ]


def test_shared_destination_does_not_inflate_diversity():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_C, DESTINATION_A),
        (3, SOURCE_A, DESTINATION_A),
        (4, SOURCE_B, DESTINATION_A),
        (5, SOURCE_C, DESTINATION_A),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=2,
    )

    assert alerts == []


def test_shared_destinations_count_independently():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=2,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
        SOURCE_B,
    ]

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:3"],
        ["TEST:2", "TEST:4"],
    ]


def test_repeated_destinations_remain_source_specific():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_A),
        (3, SOURCE_B, DESTINATION_B),
        (4, SOURCE_A, DESTINATION_B),
        (5, SOURCE_A, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
    ]

    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:3",
        "TEST:5",
        "TEST:6",
    ]


def test_three_sources_with_shared_destinations():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_C, DESTINATION_A),
        (3, SOURCE_A, DESTINATION_B),
        (4, SOURCE_B, DESTINATION_B),
        (5, SOURCE_C, DESTINATION_A),
        (6, SOURCE_A, DESTINATION_C),
        (7, SOURCE_B, DESTINATION_C),
        (8, SOURCE_C, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
        SOURCE_B,
    ]

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:4", "TEST:7"],
        ["TEST:2", "TEST:5", "TEST:8"],
    ]


def test_inactive_source_expires_on_next_observation():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_A, DESTINATION_B),
        (2, SOURCE_B, DESTINATION_A),
        (3, SOURCE_B, DESTINATION_B),
        (10, SOURCE_A, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert alerts == []


def test_one_source_expires_while_another_remains_active():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_A, DESTINATION_B),
        (4, SOURCE_B, DESTINATION_A),
        (5, SOURCE_B, DESTINATION_B),
        (7, SOURCE_A, DESTINATION_C),
        (8, SOURCE_B, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_B,
    ]

    assert alerts[0].record_ids == [
        "TEST:3", "TEST:4", "TEST:6",
    ]


def test_source_specific_inclusive_boundary():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_B),
        (5, SOURCE_A, DESTINATION_C),
        (6.000001, SOURCE_B, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
    ]

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:3", "TEST:5",
    ]


def test_partial_expiry_does_not_affect_another_source():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_A),
        (3, SOURCE_B, DESTINATION_B),
        (4, SOURCE_A, DESTINATION_B),
        (6, SOURCE_A, DESTINATION_C),
        (6, SOURCE_B, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
        SOURCE_B,
    ]

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:3", "TEST:5", "TEST:6"],
        ["TEST:2", "TEST:4", "TEST:7"],
    ]


def test_final_expiry_does_not_remove_shared_destination():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (2, SOURCE_B, DESTINATION_A),
        (3, SOURCE_A, DESTINATION_B),
        (4, SOURCE_B, DESTINATION_B),
        (6, SOURCE_A, DESTINATION_C),
        (7, SOURCE_B, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_B,
    ]

    assert alerts[0].record_ids == [
        "TEST:2", "TEST:4", "TEST:6",
    ]


def test_interleaved_alert_evidence_contains_one_source():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_B),
        (4, SOURCE_A, DESTINATION_C),
        (5, SOURCE_B, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=2,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
        SOURCE_B,
        SOURCE_A,
        SOURCE_B,
    ]

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:3"],
        ["TEST:2", "TEST:4"],
        ["TEST:1", "TEST:3", "TEST:5"],
        ["TEST:2", "TEST:4", "TEST:6"],
    ]


def test_interleaved_first_seen_is_source_specific():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (2, SOURCE_B, DESTINATION_A),
        (3, SOURCE_A, DESTINATION_B),
        (4, SOURCE_B, DESTINATION_B),
        (5, SOURCE_A, DESTINATION_C),
        (6, SOURCE_B, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
        SOURCE_B,
    ]

    assert [
        alert.first_seen
        for alert in alerts
    ] == [
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + timedelta(seconds=2),
    ]


def test_interleaved_equal_timestamp_processing_order():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (0, SOURCE_B, DESTINATION_A),
        (0, SOURCE_B, DESTINATION_B),
        (0, SOURCE_A, DESTINATION_B),
        (0, SOURCE_C, DESTINATION_A),
        (0, SOURCE_C, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=2,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_B,
        SOURCE_A,
        SOURCE_C,
    ]

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
        "TEST:4",
        "TEST:6",
    ]

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:2", "TEST:3"],
        ["TEST:1", "TEST:4"],
        ["TEST:5", "TEST:6"],
    ]


def test_interleaved_evidence_lists_are_independent():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=2,
    )

    assert len(alerts) == 2

    assert alerts[0].record_ids is not alerts[1].record_ids

    alerts[0].record_ids.append("SYNTHETIC:99")

    assert alerts[1].record_ids == [
        "TEST:2",
        "TEST:4",
    ]

    assert [
        record.record_id
        for record in records
    ] == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
        "TEST:4",
    ]

def test_combined_multi_source_detection_outcomes():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_C),
        (4, SOURCE_A, DESTINATION_A),
        (5, SOURCE_C, DESTINATION_B),
        (6, SOURCE_B, DESTINATION_B),
        (7, SOURCE_A, DESTINATION_C),
        (8, SOURCE_C, DESTINATION_A),
        (9, SOURCE_A, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 3

    assert get_alert_sources(alerts, records) == [
        SOURCE_B,
        SOURCE_A,
        SOURCE_A,
    ]

    assert get_trigger_record_ids(alerts) == [
        "TEST:7",
        "TEST:8",
        "TEST:10",
    ]

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:2", "TEST:4", "TEST:7"],
        ["TEST:3", "TEST:5", "TEST:8"],
        ["TEST:5", "TEST:8", "TEST:10"],
    ]

    assert [
        alert.first_seen
        for alert in alerts
    ] == [
        BASE_TIMESTAMP + timedelta(seconds=1),
        BASE_TIMESTAMP + timedelta(seconds=2),
        BASE_TIMESTAMP + timedelta(seconds=4),
    ]


def test_multi_source_against_independent_reference():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_C),
        (4, SOURCE_A, DESTINATION_A),
        (5, SOURCE_C, DESTINATION_B),
        (6, SOURCE_B, DESTINATION_B),
        (7, SOURCE_A, DESTINATION_C),
        (8, SOURCE_C, DESTINATION_A),
        (9, SOURCE_A, DESTINATION_B),
    ])

    for window in (1, 2, 4, 5, 10):
        for threshold in range(1, 6):

            expected_evidence = []
            expected_first_seen = []
            expected_sources = []

            for index, current_record in enumerate(records):

                current_timestamp = (
                    current_record.connection.timestamp
                )

                current_source = (
                    current_record.connection.src_ip
                )

                window_start = (
                    current_timestamp
                    - timedelta(seconds=window)
                )

                active_records = [
                    record
                    for record in records[:index + 1]
                    if (
                        record.connection.src_ip
                        == current_source
                        and window_start
                        <= record.connection.timestamp
                        <= current_timestamp
                    )
                ]

                distinct_destinations = {
                    record.connection.dst_ip
                    for record in active_records
                }

                if len(distinct_destinations) >= threshold:

                    expected_evidence.append([
                        record.record_id
                        for record in active_records
                    ])

                    expected_first_seen.append(
                        active_records[0].connection.timestamp
                    )

                    expected_sources.append(current_source)

            alerts = execute_diversity_rule(
                records,
                threshold=threshold,
                window=window,
                cooldown=0,
            )

            context = (
                f"window={window}, "
                f"threshold={threshold}"
            )

            assert [
                alert.record_ids
                for alert in alerts
            ] == expected_evidence, (
                f"Evidence mismatch: {context}"
            )

            assert [
                alert.first_seen
                for alert in alerts
            ] == expected_first_seen, (
                f"Timestamp mismatch: {context}"
            )

            assert get_alert_sources(
                alerts, records
            ) == expected_sources, (
                f"Source mismatch: {context}"
            )

def test_diversity_first_alert_ignores_cooldown():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=100,
    )

    assert len(alerts) == 1

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2]


def test_diversity_zero_cooldown_repeated_alerts():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (3, DESTINATION_A),
        (4, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=0,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 3, 4]


def test_diversity_positive_cooldown_suppresses_alerts():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (3, DESTINATION_A),
        (4, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=5,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2]


def test_diversity_cooldown_suppresses_equal_timestamps():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
        DESTINATION_D,
        DESTINATION_E,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=1,
    )

    assert len(alerts) == 1

    assert get_trigger_record_ids(alerts) == [
        "TEST:3",
    ]

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:2", "TEST:3",
    ]

def test_diversity_cooldown_exact_boundary():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (7, DESTINATION_A),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=5,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 7]


def test_diversity_cooldown_one_microsecond_before():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (6.999999, DESTINATION_A),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=5,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2]


def test_diversity_cooldown_one_microsecond_after():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (7.000001, DESTINATION_A),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=5,
    )

    assert get_trigger_record_ids(alerts) == [
        "TEST:3", "TEST:4",
    ]

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 7.000001]


def test_diversity_fractional_cooldown_boundary():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (0.5, DESTINATION_B),
        (1, DESTINATION_C),
        (2.499999, DESTINATION_A),
        (2.5, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=1.5,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [1, 2.5]


def test_diversity_subsecond_cooldown():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (0.25, DESTINATION_B),
        (0.5, DESTINATION_C),
        (0.75, DESTINATION_A),
        (1.0, DESTINATION_B),
        (1.25, DESTINATION_C),
        (1.5, DESTINATION_A),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
        cooldown=0.5,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [0.5, 1.0, 1.5]

def test_suppressed_observations_do_not_restart_cooldown():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_C,
        ] * 3,
        interval_seconds=1,
    )

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=3,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 5, 8]


def test_cooldown_restarts_only_after_emission():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (3, DESTINATION_A),
        (5, DESTINATION_B),
        (6, DESTINATION_C),
        (8, DESTINATION_A),
        (9, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=4,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 6]


def test_cooldown_uses_emission_not_first_seen():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (5, DESTINATION_A),
        (7, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=5,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 7]

    assert [
        alert.first_seen
        for alert in alerts
    ] == [
        BASE_TIMESTAMP,
        BASE_TIMESTAMP,
    ]


def test_diversity_cooldown_configuration_matrix():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_C,
        ] * 4,
        interval_seconds=1,
    )

    expected = {
        0: list(range(2, 12)),
        1: list(range(2, 12)),
        2: [2, 4, 6, 8, 10],
        3: [2, 5, 8, 11],
        5: [2, 7],
        10: [2],
    }

    for cooldown, expected_offsets in expected.items():
        alerts = execute_diversity_rule(
            records,
            threshold=3,
            window=20,
            cooldown=cooldown,
        )

        assert get_alert_trigger_offsets(
            alerts, records
        ) == expected_offsets, (
            f"Unexpected emissions for cooldown={cooldown}"
        )

def test_suppressed_observations_remain_in_evidence():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (3, DESTINATION_D),
        (4, DESTINATION_A),
        (5, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=3,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 5]

    assert alerts[1].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
        "TEST:4",
        "TEST:5",
        "TEST:6",
    ]


def test_window_expiry_continues_during_cooldown():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (3, DESTINATION_A),
        (4, DESTINATION_B),
        (5, DESTINATION_C),
        (6, DESTINATION_D),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=3,
        cooldown=4,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 6]

    assert alerts[1].record_ids == [
        "TEST:4",
        "TEST:5",
        "TEST:6",
        "TEST:7",
    ]

    assert alerts[1].first_seen == (
        BASE_TIMESTAMP + timedelta(seconds=3)
    )


def test_cooldown_expiry_without_threshold_satisfaction():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (10, DESTINATION_A),
        (11, DESTINATION_A),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=3,
        cooldown=5,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2]


def test_eligibility_restoration_does_not_reset_cooldown():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_B),
        (2, DESTINATION_C),
        (6, DESTINATION_A),
        (7, DESTINATION_B),
        (8, DESTINATION_C),
        (9, DESTINATION_A),
        (10, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=3,
        cooldown=8,
    )

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 10]

    assert alerts[1].record_ids == [
        "TEST:5",
        "TEST:6",
        "TEST:7",
        "TEST:8",
    ]

def test_diversity_cooldown_is_independent_per_source():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_B),
        (4, SOURCE_A, DESTINATION_C),
        (5, SOURCE_B, DESTINATION_C),
        (6, SOURCE_A, DESTINATION_A),
        (7, SOURCE_B, DESTINATION_A),
        (9, SOURCE_A, DESTINATION_B),
        (10, SOURCE_B, DESTINATION_B),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=20,
        cooldown=5,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
        SOURCE_B,
        SOURCE_A,
        SOURCE_B,
    ]

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [4, 5, 9, 10]


def test_new_source_not_suppressed_by_existing_source():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_A, DESTINATION_B),
        (2, SOURCE_A, DESTINATION_C),
        (3, SOURCE_B, DESTINATION_A),
        (4, SOURCE_B, DESTINATION_B),
        (5, SOURCE_B, DESTINATION_C),
        (6, SOURCE_C, DESTINATION_A),
        (7, SOURCE_C, DESTINATION_B),
        (8, SOURCE_C, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
        cooldown=100,
    )

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
        SOURCE_B,
        SOURCE_C,
    ]

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 5, 8]

def test_diversity_cooldown_against_independent_reference():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_C),
        (4, SOURCE_A, DESTINATION_A),
        (5, SOURCE_C, DESTINATION_B),
        (6, SOURCE_B, DESTINATION_B),
        (7, SOURCE_A, DESTINATION_C),
        (8, SOURCE_C, DESTINATION_A),
        (9, SOURCE_A, DESTINATION_B),
        (10, SOURCE_B, DESTINATION_A),
        (11, SOURCE_C, DESTINATION_C),
        (12, SOURCE_A, DESTINATION_D),
        (13, SOURCE_B, DESTINATION_C),
        (14, SOURCE_C, DESTINATION_B),
    ])

    for window in (2, 5, 10):
        for threshold in (1, 2, 3, 4):
            for cooldown in (0, 1, 3, 5, 10):

                expected_evidence = []
                expected_first_seen = []
                expected_sources = []
                expected_trigger_offsets = []

                last_emissions = {}

                for index, current_record in enumerate(records):

                    current_timestamp = (
                        current_record.connection.timestamp
                    )

                    current_source = (
                        current_record.connection.src_ip
                    )

                    window_start = (
                        current_timestamp
                        - timedelta(seconds=window)
                    )

                    active_records = [
                        record
                        for record in records[:index + 1]
                        if (
                            record.connection.src_ip
                            == current_source
                            and window_start
                            <= record.connection.timestamp
                            <= current_timestamp
                        )
                    ]

                    distinct_destinations = {
                        record.connection.dst_ip
                        for record in active_records
                    }

                    if len(distinct_destinations) < threshold:
                        continue

                    previous_emission = last_emissions.get(
                        current_source
                    )

                    if previous_emission is not None:
                        elapsed = (
                            current_timestamp
                            - previous_emission
                        )

                        if elapsed < timedelta(
                            seconds=cooldown
                        ):
                            continue

                    expected_evidence.append([
                        record.record_id
                        for record in active_records
                    ])

                    expected_first_seen.append(
                        active_records[0].connection.timestamp
                    )

                    expected_sources.append(
                        current_source
                    )

                    expected_trigger_offsets.append(
                        (
                            current_timestamp
                            - BASE_TIMESTAMP
                        ).total_seconds()
                    )

                    last_emissions[current_source] = (
                        current_timestamp
                    )

                alerts = execute_diversity_rule(
                    records,
                    threshold=threshold,
                    window=window,
                    cooldown=cooldown,
                )

                context = (
                    f"window={window}, "
                    f"threshold={threshold}, "
                    f"cooldown={cooldown}"
                )

                assert [
                    alert.record_ids
                    for alert in alerts
                ] == expected_evidence, (
                    f"Evidence mismatch: {context}"
                )

                assert [
                    alert.first_seen
                    for alert in alerts
                ] == expected_first_seen, (
                    f"Timestamp mismatch: {context}"
                )

                assert get_alert_sources(
                    alerts, records
                ) == expected_sources, (
                    f"Source mismatch: {context}"
                )

                assert get_alert_trigger_offsets(
                    alerts, records
                ) == expected_trigger_offsets, (
                    f"Emission mismatch: {context}"
                )

def test_diversity_complete_alert_contract():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_C,
        ],
        interval_seconds=1,
    )

    alerts = execute_diversity_rule(records)

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:1", "TEST:2", "TEST:3"],
    )


def test_diversity_alert_contract_with_repeated_destinations():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_B,
            DESTINATION_C,
        ],
        interval_seconds=1,
    )

    alerts = execute_diversity_rule(records)

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        [
            "TEST:1",
            "TEST:2",
            "TEST:3",
            "TEST:4",
            "TEST:5",
        ],
    )


def test_diversity_alert_metadata_across_sources():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_B),
        (4, SOURCE_A, DESTINATION_C),
        (5, SOURCE_B, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(records)

    assert len(alerts) == 2

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:1", "TEST:3", "TEST:5"],
    )

    assert_diversity_alert_contract(
        alerts[1],
        records,
        ["TEST:2", "TEST:4", "TEST:6"],
    )


def test_diversity_alert_metadata_after_cooldown():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_C,
        ] * 3,
        interval_seconds=1,
    )

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=3,
        cooldown=3,
    )

    assert len(alerts) == 3

    expected_evidence = [
        ["TEST:1", "TEST:2", "TEST:3"],
        ["TEST:3", "TEST:4", "TEST:5", "TEST:6"],
        ["TEST:6", "TEST:7", "TEST:8", "TEST:9"],
    ]

    for alert, expected_ids in zip(
        alerts, expected_evidence
    ):
        assert_diversity_alert_contract(
            alert,
            records,
            expected_ids,
        )

def test_diversity_evidence_excludes_expired_duplicates():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (3, DESTINATION_A),
        (4, DESTINATION_B),
        (5, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=3,
    )

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:3", "TEST:4", "TEST:5"],
    )


def test_diversity_evidence_excludes_unrelated_active_records():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_D),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_C, DESTINATION_E),
        (4, SOURCE_A, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=10,
    )

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:1", "TEST:3", "TEST:5"],
    )


def test_diversity_evidence_excludes_future_observations():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_C,
            DESTINATION_D,
            DESTINATION_E,
        ],
        interval_seconds=1,
    )

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        cooldown=100,
    )

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:1", "TEST:2", "TEST:3"],
    )


def test_diversity_evidence_excludes_later_equal_timestamp_records():
    records = make_destination_observations([
        DESTINATION_A,
        DESTINATION_B,
        DESTINATION_C,
        DESTINATION_D,
        DESTINATION_E,
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        cooldown=1,
    )

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:1", "TEST:2", "TEST:3"],
    )


def test_diversity_evidence_preserves_all_retained_duplicates():
    records = make_timed_destination_observations([
        (0, DESTINATION_A),
        (1, DESTINATION_A),
        (2, DESTINATION_A),
        (3, DESTINATION_B),
        (4, DESTINATION_B),
        (5, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=4,
    )

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        [
            "TEST:2",
            "TEST:3",
            "TEST:4",
            "TEST:5",
            "TEST:6",
        ],
    )

def test_diversity_evidence_not_sorted_by_record_id():
    records = [
        make_observation(
            "TEST:20",
            DESTINATION_A,
            0,
        ),
        make_observation(
            "TEST:3",
            DESTINATION_B,
            1,
        ),
        make_observation(
            "TEST:11",
            DESTINATION_C,
            2,
        ),
    ]

    alerts = execute_diversity_rule(records)

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:20", "TEST:3", "TEST:11"],
    )


def test_diversity_equal_timestamp_evidence_order():
    records = [
        make_observation("TEST:9", DESTINATION_A),
        make_observation("TEST:2", DESTINATION_B),
        make_observation("TEST:7", DESTINATION_A),
        make_observation("TEST:1", DESTINATION_C),
    ]

    alerts = execute_diversity_rule(records)

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:9", "TEST:2", "TEST:7", "TEST:1"],
    )

    assert alerts[0].first_seen == BASE_TIMESTAMP


def test_diversity_first_seen_not_theoretical_window_start():
    records = make_timed_destination_observations([
        (10, DESTINATION_A),
        (11, DESTINATION_B),
        (12, DESTINATION_C),
    ])

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=5,
    )

    assert len(alerts) == 1

    assert alerts[0].first_seen == (
        BASE_TIMESTAMP + timedelta(seconds=10)
    )

    assert alerts[0].first_seen != (
        BASE_TIMESTAMP + timedelta(seconds=7)
    )

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:1", "TEST:2", "TEST:3"],
    )

def test_diversity_earlier_evidence_survives_later_expiry():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_C,
            DESTINATION_D,
            DESTINATION_E,
        ],
        interval_seconds=2,
    )

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=4,
    )

    assert len(alerts) == 3

    assert [
        alert.record_ids
        for alert in alerts
    ] == [
        ["TEST:1", "TEST:2", "TEST:3"],
        ["TEST:2", "TEST:3", "TEST:4"],
        ["TEST:3", "TEST:4", "TEST:5"],
    ]

    assert alerts[0].first_seen == BASE_TIMESTAMP


def test_diversity_all_alert_evidence_lists_independent():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_C,
        ] * 3,
        interval_seconds=1,
    )

    alerts = execute_diversity_rule(records)

    assert len(alerts) == 7

    assert len({
        id(alert)
        for alert in alerts
    }) == len(alerts)

    assert len({
        id(alert.record_ids)
        for alert in alerts
    }) == len(alerts)

    previous_evidence = [
        list(alert.record_ids)
        for alert in alerts[1:]
    ]

    alerts[0].record_ids.clear()

    assert [
        alert.record_ids
        for alert in alerts[1:]
    ] == previous_evidence


def test_diversity_combined_processing_preserves_input():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_B),
        (4, SOURCE_A, DESTINATION_C),
        (5, SOURCE_B, DESTINATION_C),
        (6, SOURCE_A, DESTINATION_A),
        (7, SOURCE_B, DESTINATION_A),
        (8, SOURCE_A, DESTINATION_B),
        (9, SOURCE_B, DESTINATION_B),
    ])

    original_records = deepcopy(records)

    original_object_ids = [
        id(record)
        for record in records
    ]

    original_connection_ids = [
        id(record.connection)
        for record in records
    ]

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=4,
        cooldown=4,
    )

    assert len(alerts) == 4

    assert records == original_records

    assert [
        id(record)
        for record in records
    ] == original_object_ids

    assert [
        id(record.connection)
        for record in records
    ] == original_connection_ids


def test_diversity_repeated_execution_preserves_prior_alerts():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_C,
        ] * 3,
        interval_seconds=1,
    )

    rule = DestinationDiversityRule(
        diversity_threshold=3,
        window_seconds=3,
        cooldown_seconds=3,
    )

    first_alerts = rule.detect(records)
    first_snapshot = deepcopy(first_alerts)

    second_alerts = rule.detect(records)

    assert len(first_alerts) == 3
    assert len(second_alerts) == 3

    assert first_alerts == first_snapshot
    assert second_alerts == first_snapshot

    assert first_alerts is not second_alerts

    for first, second in zip(
        first_alerts, second_alerts
    ):
        assert first is not second
        assert first.record_ids is not second.record_ids

    second_alerts[0].record_ids.clear()

    assert first_alerts == first_snapshot

def test_diversity_mixed_protocol_evidence_contract():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_C,
        ],
        interval_seconds=1,
    )

    records[1].connection.protocol = "UDP"
    records[1].connection.dst_port = 53
    records[1].connection.connection_state = "N/A"

    records[2].connection.protocol = "ICMP"
    records[2].connection.src_port = None
    records[2].connection.dst_port = None
    records[2].connection.connection_state = "N/A"

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=3,
        cooldown=5,
    )

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:1", "TEST:2", "TEST:3", "TEST:4"],
    )

def test_diversity_missing_ports_preserve_evidence():
    records = make_destination_observations(
        [
            DESTINATION_A,
            DESTINATION_B,
            DESTINATION_C,
        ],
        interval_seconds=1,
    )

    records[0].connection.src_port = None
    records[1].connection.dst_port = None

    records[0].validation_status = "WARNING"
    records[1].validation_status = "WARNING"

    alerts = execute_diversity_rule(records)

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:1", "TEST:2", "TEST:3"],
    )

def test_diversity_missing_connection_does_not_enter_evidence():
    records = [
        make_observation(
            "TEST:1",
            DESTINATION_A,
            0,
        ),
        make_record(
            "TEST:2",
            parsed=False,
        ),
        make_observation(
            "TEST:3",
            DESTINATION_B,
            1,
        ),
        make_observation(
            "TEST:4",
            DESTINATION_C,
            2,
        ),
    ]

    alerts = execute_diversity_rule(records)

    assert len(alerts) == 1

    assert_diversity_alert_contract(
        alerts[0],
        records,
        ["TEST:1", "TEST:3", "TEST:4"],
    )

def test_diversity_complete_combined_alert_contract():
    records = make_multi_source_observations([
        (0, SOURCE_A, DESTINATION_A),
        (1, SOURCE_B, DESTINATION_A),
        (2, SOURCE_A, DESTINATION_B),
        (3, SOURCE_B, DESTINATION_B),
        (4, SOURCE_A, DESTINATION_C),
        (5, SOURCE_B, DESTINATION_C),
        (6, SOURCE_A, DESTINATION_A),
        (7, SOURCE_B, DESTINATION_A),
        (8, SOURCE_A, DESTINATION_B),
        (9, SOURCE_B, DESTINATION_B),
        (10, SOURCE_A, DESTINATION_C),
        (11, SOURCE_B, DESTINATION_C),
    ])

    original_records = deepcopy(records)

    alerts = execute_diversity_rule(
        records,
        threshold=3,
        window=4,
        cooldown=4,
    )

    assert len(alerts) == 4

    assert get_alert_sources(alerts, records) == [
        SOURCE_A,
        SOURCE_B,
        SOURCE_A,
        SOURCE_B,
    ]

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [4, 5, 8, 9]

    expected_evidence = [
        ["TEST:1", "TEST:3", "TEST:5"],
        ["TEST:2", "TEST:4", "TEST:6"],
        ["TEST:5", "TEST:7", "TEST:9"],
        ["TEST:6", "TEST:8", "TEST:10"],
    ]

    for alert, expected_ids in zip(
        alerts, expected_evidence
    ):
        assert_diversity_alert_contract(
            alert,
            records,
            expected_ids,
        )

    assert [
        alert.first_seen
        for alert in alerts
    ] == [
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + timedelta(seconds=1),
        BASE_TIMESTAMP + timedelta(seconds=4),
        BASE_TIMESTAMP + timedelta(seconds=5),
    ]

    assert len({
        id(alert.record_ids)
        for alert in alerts
    }) == 4

    assert records == original_records

if __name__ == "__main__":
    run_tests(globals())