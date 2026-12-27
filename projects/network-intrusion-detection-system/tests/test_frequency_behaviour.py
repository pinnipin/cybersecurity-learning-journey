
from datetime import datetime, timezone, timedelta
from copy import deepcopy

from models import Alert
from rules.high_connection_frequency import HighConnectionFrequencyRule
from tests.fixtures import make_record
from tests.runner import run_tests


BASE_TIMESTAMP = datetime(
    2026, 1, 1, 12, 0, 0,
    tzinfo=timezone.utc
)

RULE_ID = "HIGH_CONNECTION_FREQUENCY"


def make_observation(
    record_id,
    offset_seconds=0,
    src_ip="192.168.1.10"
):
    record = make_record(record_id)

    record.connection.timestamp = (
        BASE_TIMESTAMP
        + timedelta(seconds=offset_seconds)
    )

    record.connection.src_ip = src_ip

    return record


def make_observations(
    count,
    interval_seconds=0,
    src_ip="192.168.1.10"
):
    return [
        make_observation(
            record_id=f"TEST:{index + 1}",
            offset_seconds=index * interval_seconds,
            src_ip=src_ip
        )
        for index in range(count)
    ]


def execute_frequency_rule(
    records,
    threshold=5,
    window=10,
    cooldown=0
):
    rule = HighConnectionFrequencyRule(
        threshold,
        window,
        cooldown
    )

    return rule.detect(records)


def test_threshold_empty_input():
    alerts = execute_frequency_rule([])

    assert alerts == []


def test_threshold_single_observation():
    records = make_observations(1)

    alerts = execute_frequency_rule(records)

    assert alerts == []


def test_immediately_below_threshold():
    records = make_observations(4)

    alerts = execute_frequency_rule(records)

    assert alerts == []


def test_exact_threshold():
    records = make_observations(5)

    alerts = execute_frequency_rule(records)

    assert len(alerts) == 1


def test_immediately_above_threshold():
    records = make_observations(6)

    alerts = execute_frequency_rule(records)

    assert len(alerts) == 2


def test_multiple_observations_above_threshold():
    records = make_observations(10)

    alerts = execute_frequency_rule(records)

    assert len(alerts) == 6


def test_minimum_threshold():
    records = make_observations(1)

    alerts = execute_frequency_rule(
        records,
        threshold=1
    )

    assert len(alerts) == 1


def test_minimum_threshold_multiple_observations():
    records = make_observations(5)

    alerts = execute_frequency_rule(
        records,
        threshold=1
    )

    assert len(alerts) == 5


def test_alternative_threshold():
    records = make_observations(5)

    alerts = execute_frequency_rule(
        records,
        threshold=3
    )

    assert len(alerts) == 3


def test_threshold_greater_than_input_size():
    records = make_observations(20)

    alerts = execute_frequency_rule(
        records,
        threshold=100
    )

    assert alerts == []


def test_exact_threshold_evidence():
    records = make_observations(5)

    alerts = execute_frequency_rule(records)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
        "TEST:4",
        "TEST:5"
    ]

    assert alert.first_seen == BASE_TIMESTAMP
    assert alert.rule_id == RULE_ID
    assert alert.severity == "MEDIUM"
    assert alert.alert_id is None

def test_repeated_threshold_evidence():
    records = make_observations(7)

    alerts = execute_frequency_rule(records)

    assert len(alerts) == 3

    for index, alert in enumerate(alerts):
        expected_count = 5 + index

        expected_ids = [
            f"TEST:{number}"
            for number in range(1, expected_count + 1)
        ]

        assert alert.record_ids == expected_ids
        assert alert.first_seen == BASE_TIMESTAMP
        assert alert.rule_id == RULE_ID
        assert alert.severity == "MEDIUM"
        assert alert.alert_id is None

def test_all_observations_inside_window():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate([0, 2, 4, 6, 8], 1)
    ]

    alerts = execute_frequency_rule(records, 5, 10, 0)

    assert len(alerts) == 1
    assert alerts[0].record_ids == [
        record.record_id for record in records
    ]


def test_exact_window_boundary():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate([0, 2, 4, 6, 10], 1)
    ]

    alerts = execute_frequency_rule(records, 5, 10, 0)

    assert len(alerts) == 1
    assert alerts[0].record_ids == [
        record.record_id for record in records
    ]


def test_just_outside_window_boundary():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate([0, 2, 4, 6, 10.000001], 1)
    ]

    alerts = execute_frequency_rule(records, 5, 10, 0)

    assert alerts == []


def test_just_inside_window_boundary():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate([0, 2, 4, 6, 9.999999], 1)
    ]

    alerts = execute_frequency_rule(records, 5, 10, 0)

    assert len(alerts) == 1


def test_expired_observation_excluded():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate([0, 11, 12, 13, 14, 15], 1)
    ]

    alerts = execute_frequency_rule(records, 5, 10, 0)

    assert len(alerts) == 1
    assert alerts[0].record_ids == [
        record.record_id for record in records[1:]
    ]


def test_multiple_expired_observations():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate([0, 1, 2, 20, 21, 22, 23, 24], 1)
    ]

    alerts = execute_frequency_rule(records, 5, 10, 0)

    assert len(alerts) == 1
    assert alerts[0].record_ids == [
        record.record_id for record in records[3:]
    ]


def test_sparse_observations():
    records = make_observations(10, interval_seconds=11)

    alerts = execute_frequency_rule(records, 2, 10, 0)

    assert alerts == []


def test_window_recovery_after_long_gap():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate([0, 100, 101, 102, 103, 104], 1)
    ]

    alerts = execute_frequency_rule(records, 5, 10, 0)

    assert len(alerts) == 1
    assert alerts[0].record_ids == [
        record.record_id for record in records[1:]
    ]


def test_identical_observation_timestamps():
    records = make_observations(5, interval_seconds=0)

    alerts = execute_frequency_rule(records, 5, 10, 0)

    assert len(alerts) == 1
    assert len(alerts[0].record_ids) == 5


def test_fractional_window():
    records = [
        make_observation("TEST:1", 0),
        make_observation("TEST:2", 0.25),
        make_observation("TEST:3", 0.5),
    ]

    alerts = execute_frequency_rule(records, 3, 0.5, 0)

    assert len(alerts) == 1


def test_fractional_window_expiration():
    records = [
        make_observation("TEST:1", 0),
        make_observation("TEST:2", 0.25),
        make_observation("TEST:3", 0.500001),
    ]

    alerts = execute_frequency_rule(records, 3, 0.5, 0)

    assert alerts == []


def test_sliding_window_evidence_updates():
    records = make_observations(5, interval_seconds=2)

    alerts = execute_frequency_rule(records, 3, 4, 0)

    assert len(alerts) == 3

    for i, alert in enumerate(alerts):
        assert alert.record_ids == [
            record.record_id for record in records[i:i + 3]
        ]
        assert alert.first_seen == records[i].connection.timestamp


SOURCE_A = "192.168.1.10"
SOURCE_B = "192.168.1.20"
SOURCE_C = "192.168.1.30"


def make_source_observations(observations):
    return [
        make_observation(
            record_id=f"TEST:{index}",
            offset_seconds=offset,
            src_ip=source
        )
        for index, (offset, source) in enumerate(
            observations, 1
        )
    ]


def test_combined_sources_below_individual_threshold():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_A),
        (3, SOURCE_B)
    ])

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert alerts == []


def test_only_first_source_reaches_threshold():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_A),
        (2, SOURCE_A),
        (3, SOURCE_B),
        (4, SOURCE_B)
    ])

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 1
    assert alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3"
    ]


def test_only_second_source_reaches_threshold():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_A),
        (2, SOURCE_B),
        (3, SOURCE_B),
        (4, SOURCE_B)
    ])

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 1
    assert alerts[0].record_ids == [
        "TEST:3",
        "TEST:4",
        "TEST:5"
    ]


def test_both_sources_reach_threshold():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_A),
        (2, SOURCE_A),
        (3, SOURCE_B),
        (4, SOURCE_B),
        (5, SOURCE_B)
    ])

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 2

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:2", "TEST:3"
    ]

    assert alerts[1].record_ids == [
        "TEST:4", "TEST:5", "TEST:6"
    ]


def test_interleaved_source_observations():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_A),
        (3, SOURCE_B),
        (4, SOURCE_A),
        (5, SOURCE_B)
    ])

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 2

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:3", "TEST:5"
    ]

    assert alerts[1].record_ids == [
        "TEST:2", "TEST:4", "TEST:6"
    ]


def test_unequal_source_observation_counts():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_A),
        (3, SOURCE_B),
        (4, SOURCE_A),
        (5, SOURCE_A),
        (6, SOURCE_A)
    ])

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 3

    expected_evidence = [
        ["TEST:1", "TEST:3", "TEST:5"],
        ["TEST:1", "TEST:3", "TEST:5", "TEST:6"],
        ["TEST:1", "TEST:3", "TEST:5", "TEST:6", "TEST:7"]
    ]

    assert [
        alert.record_ids for alert in alerts
    ] == expected_evidence


def test_multiple_independent_sources():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_C),
        (3, SOURCE_A),
        (4, SOURCE_B),
        (5, SOURCE_C)
    ])

    alerts = execute_frequency_rule(records, 2, 10, 0)

    assert len(alerts) == 3

    assert [
        alert.record_ids for alert in alerts
    ] == [
        ["TEST:1", "TEST:4"],
        ["TEST:2", "TEST:5"],
        ["TEST:3", "TEST:6"]
    ]


def test_many_sources_below_threshold():
    records = [
        make_observation(
            record_id=f"TEST:{index}",
            offset_seconds=0,
            src_ip=f"192.168.1.{index}"
        )
        for index in range(1, 101)
    ]

    alerts = execute_frequency_rule(records, 2, 10, 0)

    assert alerts == []


def test_independent_source_window_expiration():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_A),
        (12, SOURCE_B),
        (14, SOURCE_B),
        (16, SOURCE_A),
        (16, SOURCE_B)
    ])

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:3",
        "TEST:4",
        "TEST:6"
    ]

    assert alerts[0].first_seen == (
        BASE_TIMESTAMP + timedelta(seconds=12)
    )


def test_independent_source_window_recovery():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_A),
        (2, SOURCE_B),
        (3, SOURCE_B),
        (4, SOURCE_B),
        (20, SOURCE_A),
        (21, SOURCE_A),
        (22, SOURCE_A)
    ])

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 2

    assert alerts[0].record_ids == [
        "TEST:3", "TEST:4", "TEST:5"
    ]

    assert alerts[1].record_ids == [
        "TEST:6", "TEST:7", "TEST:8"
    ]

    assert alerts[0].first_seen == (
        BASE_TIMESTAMP + timedelta(seconds=2)
    )

    assert alerts[1].first_seen == (
        BASE_TIMESTAMP + timedelta(seconds=20)
    )


def test_same_source_different_destinations():
    records = make_observations(
        3,
        interval_seconds=1,
        src_ip=SOURCE_A
    )

    destinations = [
        "192.0.2.10",
        "192.0.2.20",
        "192.0.2.30"
    ]

    for record, destination in zip(records, destinations):
        record.connection.dst_ip = destination

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:2", "TEST:3"
    ]


def test_different_sources_same_destination():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_C)
    ])

    for record in records:
        record.connection.dst_ip = "192.0.2.10"

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert alerts == []


def test_same_source_different_protocols():
    records = make_observations(
        3,
        interval_seconds=1,
        src_ip=SOURCE_A
    )

    # TCP observation
    records[0].connection.protocol = "TCP"

    # UDP observation
    records[1].connection.protocol = "UDP"
    records[1].connection.connection_state = "N/A"
    records[1].connection.dst_port = 53

    # ICMP observation
    records[2].connection.protocol = "ICMP"
    records[2].connection.connection_state = "N/A"
    records[2].connection.src_port = None
    records[2].connection.dst_port = None

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:2", "TEST:3"
    ]


def test_no_cross_source_evidence_contamination():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_A),
        (3, SOURCE_B),
        (4, SOURCE_A),
        (5, SOURCE_B)
    ])

    alerts = execute_frequency_rule(records, 2, 10, 0)

    assert len(alerts) == 4

    record_lookup = {
        record.record_id: record
        for record in records
    }

    affected_sources = set()

    for alert in alerts:
        evidence_sources = {
            record_lookup[record_id].connection.src_ip
            for record_id in alert.record_ids
        }

        assert len(evidence_sources) == 1

        affected_sources.update(evidence_sources)

    assert affected_sources == {
        SOURCE_A,
        SOURCE_B
    }

    assert [
        alert.record_ids for alert in alerts
    ] == [
        ["TEST:1", "TEST:3"],
        ["TEST:2", "TEST:4"],
        ["TEST:1", "TEST:3", "TEST:5"],
        ["TEST:2", "TEST:4", "TEST:6"]
    ]


def get_alert_trigger_offsets(alerts, records):
    record_lookup = {
        record.record_id: record
        for record in records
    }

    return [
        (
            record_lookup[alert.record_ids[-1]]
            .connection.timestamp - BASE_TIMESTAMP
        ).total_seconds()
        for alert in alerts
    ]

def test_first_alert_ignores_cooldown():
    records = make_observations(
        3,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 10, 100)

    assert len(alerts) == 1
    assert get_alert_trigger_offsets(alerts, records) == [2]


def test_alert_suppressed_during_cooldown():
    records = make_observations(
        5,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 10, 10)

    assert len(alerts) == 1
    assert get_alert_trigger_offsets(alerts, records) == [2]


def test_zero_cooldown_allows_repeated_alerts():
    records = make_observations(
        5,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 3
    assert get_alert_trigger_offsets(alerts, records) == [
        2, 3, 4
    ]


def test_identical_timestamps_positive_cooldown():
    records = make_observations(
        10,
        interval_seconds=0
    )

    alerts = execute_frequency_rule(records, 3, 10, 5)

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:2", "TEST:3"
    ]


def test_exact_cooldown_boundary():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate([0, 1, 2, 7], 1)
    ]

    alerts = execute_frequency_rule(records, 3, 20, 5)

    assert len(alerts) == 2
    assert get_alert_trigger_offsets(alerts, records) == [
        2, 7
    ]


def test_just_before_cooldown_boundary():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate(
            [0, 1, 2, 6.999999], 1
        )
    ]

    alerts = execute_frequency_rule(records, 3, 20, 5)

    assert len(alerts) == 1
    assert get_alert_trigger_offsets(alerts, records) == [2]


def test_just_after_cooldown_boundary():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate(
            [0, 1, 2, 7.000001], 1
        )
    ]

    alerts = execute_frequency_rule(records, 3, 20, 5)

    assert len(alerts) == 2
    assert get_alert_trigger_offsets(alerts, records) == [
        2, 7.000001
    ]


def test_suppressed_alert_does_not_reset_cooldown():
    records = make_observations(
        8,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 20, 5)

    assert len(alerts) == 2
    assert get_alert_trigger_offsets(alerts, records) == [
        2, 7
    ]


def test_cooldown_resets_after_emitted_alert():
    records = make_observations(
        13,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 20, 5)

    assert len(alerts) == 3
    assert get_alert_trigger_offsets(alerts, records) == [
        2, 7, 12
    ]


def test_cooldown_uses_trigger_not_first_seen():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate(
            [0, 4, 8, 9, 13], 1
        )
    ]

    alerts = execute_frequency_rule(records, 3, 20, 5)

    assert len(alerts) == 2

    assert get_alert_trigger_offsets(alerts, records) == [
        8, 13
    ]

    assert alerts[0].first_seen == BASE_TIMESTAMP
    assert alerts[1].first_seen == BASE_TIMESTAMP


def test_cooldown_uses_actual_emission_time():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate(
            [0, 1, 2, 9, 12, 14], 1
        )
    ]

    alerts = execute_frequency_rule(records, 3, 30, 5)

    assert len(alerts) == 3

    assert get_alert_trigger_offsets(alerts, records) == [
        2, 9, 14
    ]


def test_first_alert_independent_of_other_source():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_A),
        (2, SOURCE_B),
        (3, SOURCE_B)
    ])

    alerts = execute_frequency_rule(records, 2, 10, 100)

    assert len(alerts) == 2

    assert [
        alert.record_ids for alert in alerts
    ] == [
        ["TEST:1", "TEST:2"],
        ["TEST:3", "TEST:4"]
    ]


def test_independent_source_cooldown_timers():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_A),
        (2, SOURCE_B),
        (3, SOURCE_B),
        (4, SOURCE_A),
        (5, SOURCE_B),
        (6, SOURCE_A),
        (7, SOURCE_B),
        (8, SOURCE_B)
    ])

    alerts = execute_frequency_rule(records, 2, 20, 5)

    assert len(alerts) == 4

    assert get_alert_trigger_offsets(alerts, records) == [
        1, 3, 6, 8
    ]

    assert [
        alert.record_ids for alert in alerts
    ] == [
        ["TEST:1", "TEST:2"],
        ["TEST:3", "TEST:4"],
        ["TEST:1", "TEST:2", "TEST:5", "TEST:7"],
        ["TEST:3", "TEST:4", "TEST:6", "TEST:8", "TEST:9"]
    ]


def test_simultaneous_source_alerts_with_cooldown():
    records = make_source_observations([
        (0, SOURCE_A),
        (0, SOURCE_B),
        (1, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_A),
        (2, SOURCE_B)
    ])

    alerts = execute_frequency_rule(records, 2, 10, 5)

    assert len(alerts) == 2

    assert get_alert_trigger_offsets(alerts, records) == [
        1, 1
    ]

    assert [
        alert.record_ids for alert in alerts
    ] == [
        ["TEST:1", "TEST:3"],
        ["TEST:2", "TEST:4"]
    ]


def test_expired_cooldown_without_threshold():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate([0, 1, 2, 20], 1)
    ]

    alerts = execute_frequency_rule(records, 3, 5, 5)

    assert len(alerts) == 1
    assert get_alert_trigger_offsets(alerts, records) == [2]


def test_threshold_recovery_after_cooldown():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate(
            [0, 1, 2, 20, 21, 22], 1
        )
    ]

    alerts = execute_frequency_rule(records, 3, 5, 5)

    assert len(alerts) == 2

    assert get_alert_trigger_offsets(alerts, records) == [
        2, 22
    ]

    assert alerts[1].record_ids == [
        "TEST:4", "TEST:5", "TEST:6"
    ]


def test_window_expiration_does_not_reset_cooldown():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate(
            [0, 1, 2, 10, 11, 12, 13], 1
        )
    ]

    alerts = execute_frequency_rule(records, 3, 3, 20)

    assert len(alerts) == 1
    assert get_alert_trigger_offsets(alerts, records) == [2]


def test_fractional_cooldown_boundary():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate(
            [0, 0.25, 0.5, 0.75, 1.0], 1
        )
    ]

    alerts = execute_frequency_rule(records, 2, 5, 0.5)

    assert len(alerts) == 2

    assert get_alert_trigger_offsets(alerts, records) == [
        0.25, 0.75
    ]


def test_fractional_cooldown_just_before_boundary():
    records = [
        make_observation(f"TEST:{i}", offset)
        for i, offset in enumerate(
            [0, 0.25, 0.749999, 0.75], 1
        )
    ]

    alerts = execute_frequency_rule(records, 2, 5, 0.5)

    assert len(alerts) == 2

    assert get_alert_trigger_offsets(alerts, records) == [
        0.25, 0.75
    ]

    assert alerts[1].record_ids == [
        "TEST:1", "TEST:2", "TEST:3", "TEST:4"
    ]


def test_evidence_references_existing_records():
    records = make_observations(
        8,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 5, 0)

    assert len(alerts) == 6

    existing_ids = {
        record.record_id
        for record in records
    }

    for alert in alerts:
        assert alert.record_ids

        assert set(alert.record_ids).issubset(
            existing_ids
        )


def test_evidence_contains_unique_record_ids():
    records = make_observations(
        10,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 5, 0)

    assert len(alerts) == 8

    for alert in alerts:
        assert len(alert.record_ids) == len(
            set(alert.record_ids)
        )


def test_evidence_chronological_order():
    records = make_observations(
        8,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 5, 0)

    assert len(alerts) == 6

    record_lookup = {
        record.record_id: record
        for record in records
    }

    for alert in alerts:
        timestamps = [
            record_lookup[record_id].connection.timestamp
            for record_id in alert.record_ids
        ]

        assert timestamps == sorted(timestamps)


def test_evidence_preserves_equal_timestamp_order():
    records = [
        make_observation("TEST:9", 0),
        make_observation("TEST:2", 0),
        make_observation("TEST:7", 0),
        make_observation("TEST:1", 0)
    ]

    alerts = execute_frequency_rule(records, 4, 10, 0)

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:9",
        "TEST:2",
        "TEST:7",
        "TEST:1"
    ]


def test_evidence_contains_more_than_threshold():
    records = make_observations(
        6,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 10, 3)

    assert len(alerts) == 2

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:2", "TEST:3"
    ]

    assert alerts[1].record_ids == [
        "TEST:1", "TEST:2", "TEST:3",
        "TEST:4", "TEST:5", "TEST:6"
    ]


def test_evidence_retains_suppressed_observations():
    records = make_observations(
        8,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 10, 5)

    assert len(alerts) == 2

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 7]

    assert alerts[1].record_ids == [
        f"TEST:{index}"
        for index in range(1, 9)
    ]


def test_evidence_excludes_expired_during_cooldown():
    records = [
        make_observation(f"TEST:{index}", offset)
        for index, offset in enumerate(
            [0, 1, 2, 3, 6, 7], 1
        )
    ]

    alerts = execute_frequency_rule(records, 3, 5, 5)

    assert len(alerts) == 2

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:2", "TEST:3"
    ]

    assert alerts[1].record_ids == [
        "TEST:3", "TEST:4",
        "TEST:5", "TEST:6"
    ]


def test_first_seen_matches_earliest_evidence():
    records = make_observations(
        10,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 4, 0)

    assert len(alerts) == 8

    record_lookup = {
        record.record_id: record
        for record in records
    }

    for alert in alerts:
        earliest_timestamp = min(
            record_lookup[record_id].connection.timestamp
            for record_id in alert.record_ids
        )

        assert alert.first_seen == earliest_timestamp


def test_first_seen_updates_after_expiration():
    records = make_observations(
        7,
        interval_seconds=2
    )

    alerts = execute_frequency_rule(records, 3, 4, 0)

    assert len(alerts) == 5

    expected_offsets = [0, 2, 4, 6, 8]

    assert [
        alert.first_seen for alert in alerts
    ] == [
        BASE_TIMESTAMP + timedelta(seconds=offset)
        for offset in expected_offsets
    ]


def test_first_seen_preserves_utc_and_precision():
    records = [
        make_observation("TEST:1", 0.123456),
        make_observation("TEST:2", 0.234567),
        make_observation("TEST:3", 0.345678)
    ]

    alerts = execute_frequency_rule(records, 3, 1, 0)

    assert len(alerts) == 1

    timestamp = alerts[0].first_seen

    assert isinstance(timestamp, datetime)
    assert timestamp.utcoffset() == timedelta(0)
    assert timestamp.microsecond == 123456

    assert timestamp == records[0].connection.timestamp


def test_successive_alert_evidence_independence():
    records = make_observations(
        5,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 3

    assert len({
        id(alert.record_ids)
        for alert in alerts
    }) == 3

    second_evidence = alerts[1].record_ids.copy()
    third_evidence = alerts[2].record_ids.copy()

    alerts[0].record_ids.clear()

    assert alerts[1].record_ids == second_evidence
    assert alerts[2].record_ids == third_evidence


def test_evidence_mutation_does_not_modify_input():
    records = make_observations(
        5,
        interval_seconds=1
    )

    original_records = deepcopy(records)

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 3

    for alert in alerts:
        alert.record_ids.clear()

    assert records == original_records


def test_multiple_alert_metadata_consistency():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_A),
        (3, SOURCE_B),
        (4, SOURCE_A),
        (5, SOURCE_B)
    ])

    alerts = execute_frequency_rule(records, 2, 10, 0)

    assert len(alerts) == 4

    for alert in alerts:
        assert isinstance(alert, Alert)
        assert alert.alert_id is None
        assert alert.rule_id == RULE_ID
        assert alert.severity == "MEDIUM"
        assert isinstance(alert.first_seen, datetime)


def test_multiple_alert_messages_valid():
    records = make_observations(
        6,
        interval_seconds=1
    )

    alerts = execute_frequency_rule(records, 3, 10, 0)

    assert len(alerts) == 4

    for alert in alerts:
        assert isinstance(alert.message, str)
        assert alert.message.strip()


def test_comprehensive_evidence_invariants():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_A),
        (3, SOURCE_B),
        (4, SOURCE_A),
        (5, SOURCE_B),
        (6, SOURCE_A),
        (7, SOURCE_B),
        (8, SOURCE_A),
        (9, SOURCE_B),
        (10, SOURCE_A),
        (11, SOURCE_B)
    ])

    threshold = 3
    window = 5
    cooldown = 3

    alerts = execute_frequency_rule(
        records,
        threshold,
        window,
        cooldown
    )

    assert len(alerts) == 4

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [4, 5, 8, 9]

    record_lookup = {
        record.record_id: record
        for record in records
    }

    record_positions = {
        record.record_id: index
        for index, record in enumerate(records)
    }

    for alert in alerts:
        assert len(alert.record_ids) >= threshold

        assert len(alert.record_ids) == len(
            set(alert.record_ids)
        )

        trigger_id = alert.record_ids[-1]
        trigger_record = record_lookup[trigger_id]

        trigger_time = trigger_record.connection.timestamp
        trigger_source = trigger_record.connection.src_ip

        trigger_position = record_positions[trigger_id]

        window_start = trigger_time - timedelta(
            seconds=window
        )

        expected_evidence = [
            record.record_id
            for record in records[:trigger_position + 1]
            if (
                record.connection.src_ip == trigger_source
                and window_start
                <= record.connection.timestamp
                <= trigger_time
            )
        ]

        assert alert.record_ids == expected_evidence

        assert alert.first_seen == (
            record_lookup[expected_evidence[0]]
            .connection.timestamp
        )

        assert alert.rule_id == RULE_ID
        assert alert.severity == "MEDIUM"
        assert alert.alert_id is None


def make_dated_observations(
    start_timestamp,
    offsets,
    src_ip=SOURCE_A
):
    records = []

    for index, offset in enumerate(offsets, 1):
        record = make_observation(
            record_id=f"TEST:{index}",
            src_ip=src_ip
        )

        record.connection.timestamp = (
            start_timestamp
            + timedelta(seconds=offset)
        )

        records.append(record)

    return records


def test_midnight_window_transition():
    start = datetime(
        2026, 1, 1, 23, 59, 58,
        tzinfo=timezone.utc
    )

    records = make_dated_observations(
        start, [0, 1, 2, 3, 4]
    )

    alerts = execute_frequency_rule(records, 3, 4, 0)

    assert len(alerts) == 3

    assert alerts[-1].record_ids == [
        record.record_id for record in records
    ]

    assert alerts[-1].first_seen == start

    assert records[-1].connection.timestamp.day == 2


def test_month_boundary_transition():
    start = datetime(
        2026, 1, 31, 23, 59, 58,
        tzinfo=timezone.utc
    )

    records = make_dated_observations(
        start, [0, 1, 2]
    )

    alerts = execute_frequency_rule(records, 3, 5, 0)

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:2", "TEST:3"
    ]

    assert alerts[0].first_seen == start
    assert records[-1].connection.timestamp.month == 2


def test_year_boundary_transition():
    start = datetime(
        2026, 12, 31, 23, 59, 58,
        tzinfo=timezone.utc
    )

    records = make_dated_observations(
        start, [0, 1, 2]
    )

    alerts = execute_frequency_rule(records, 3, 5, 0)

    assert len(alerts) == 1
    assert alerts[0].first_seen == start

    assert records[-1].connection.timestamp.year == 2027

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:2", "TEST:3"
    ]


def test_leap_day_transition():
    start = datetime(
        2028, 2, 28, 23, 59, 58,
        tzinfo=timezone.utc
    )

    records = make_dated_observations(
        start, [0, 1, 2, 3]
    )

    alerts = execute_frequency_rule(records, 3, 5, 0)

    assert len(alerts) == 2

    assert records[-1].connection.timestamp.day == 29

    assert alerts[-1].record_ids == [
        "TEST:1", "TEST:2",
        "TEST:3", "TEST:4"
    ]

    assert alerts[-1].first_seen == start


def test_observation_gap_exceeding_one_day():
    records = [
        make_observation("TEST:1", 0),
        make_observation("TEST:2", 86401)
    ]

    alerts = execute_frequency_rule(records, 2, 10, 0)

    assert alerts == []


def test_multiday_window_exact_boundary():
    records = [
        make_observation("TEST:1", 0),
        make_observation("TEST:2", 86400),
        make_observation("TEST:3", 172800)
    ]

    alerts = execute_frequency_rule(
        records, 3, 172800, 0
    )

    assert len(alerts) == 1

    assert alerts[0].record_ids == [
        "TEST:1", "TEST:2", "TEST:3"
    ]

    assert alerts[0].first_seen == BASE_TIMESTAMP


def test_multiday_window_expiration():
    records = [
        make_observation("TEST:1", 0),
        make_observation("TEST:2", 86400),
        make_observation("TEST:3", 172801)
    ]

    alerts = execute_frequency_rule(
        records, 3, 172800, 0
    )

    assert alerts == []


def test_multiday_cooldown_boundary():
    records = [
        make_observation("TEST:1", 0),
        make_observation("TEST:2", 86400),
        make_observation("TEST:3", 172799),
        make_observation("TEST:4", 172800),
        make_observation("TEST:5", 172801)
    ]

    alerts = execute_frequency_rule(
        records, 1, 259200, 172800
    )

    assert len(alerts) == 2

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [0, 172800]

    assert alerts[1].record_ids == [
        "TEST:1", "TEST:2",
        "TEST:3", "TEST:4"
    ]


def test_subthreshold_observations_not_carried_forward():
    rule = HighConnectionFrequencyRule(3, 10, 0)

    first_batch = [
        make_observation("FIRST:1", 0),
        make_observation("FIRST:2", 1)
    ]

    second_batch = [
        make_observation("SECOND:1", 2),
        make_observation("SECOND:2", 3)
    ]

    assert rule.detect(first_batch) == []
    assert rule.detect(second_batch) == []


def test_previous_alert_evidence_not_carried_forward():
    rule = HighConnectionFrequencyRule(3, 10, 0)

    first_batch = [
        make_observation("FIRST:1", 0),
        make_observation("FIRST:2", 1),
        make_observation("FIRST:3", 2)
    ]

    second_batch = [
        make_observation("SECOND:1", 3),
        make_observation("SECOND:2", 4),
        make_observation("SECOND:3", 5)
    ]

    first_alerts = rule.detect(first_batch)
    second_alerts = rule.detect(second_batch)

    assert len(first_alerts) == 1
    assert len(second_alerts) == 1

    assert first_alerts[0].record_ids == [
        "FIRST:1", "FIRST:2", "FIRST:3"
    ]

    assert second_alerts[0].record_ids == [
        "SECOND:1", "SECOND:2", "SECOND:3"
    ]


def test_multisource_history_not_carried_forward():
    rule = HighConnectionFrequencyRule(2, 10, 0)

    first_batch = [
        make_observation("FIRST:1", 0, SOURCE_A),
        make_observation("FIRST:2", 1, SOURCE_B)
    ]

    second_batch = [
        make_observation("SECOND:1", 2, SOURCE_A),
        make_observation("SECOND:2", 3, SOURCE_B)
    ]

    assert rule.detect(first_batch) == []
    assert rule.detect(second_batch) == []


def test_cooldown_not_carried_between_batches():
    rule = HighConnectionFrequencyRule(2, 10, 100)

    first_batch = [
        make_observation("FIRST:1", 0),
        make_observation("FIRST:2", 1)
    ]

    second_batch = [
        make_observation("SECOND:1", 2),
        make_observation("SECOND:2", 3)
    ]

    first_alerts = rule.detect(first_batch)
    second_alerts = rule.detect(second_batch)

    assert len(first_alerts) == 1
    assert len(second_alerts) == 1

    assert second_alerts[0].record_ids == [
        "SECOND:1", "SECOND:2"
    ]

    assert second_alerts[0].first_seen == (
        second_batch[0].connection.timestamp
    )


def test_multisource_cooldown_state_reset():
    rule = HighConnectionFrequencyRule(2, 10, 100)

    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_A),
        (3, SOURCE_B)
    ])

    first_alerts = rule.detect(records)
    second_alerts = rule.detect(records)

    assert len(first_alerts) == 2
    assert len(second_alerts) == 2

    assert first_alerts == second_alerts

    assert get_alert_trigger_offsets(
        second_alerts, records
    ) == [2, 3]


def test_complex_repeated_execution_same_instance():
    rule = HighConnectionFrequencyRule(2, 10, 3)

    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_A),
        (3, SOURCE_B),
        (4, SOURCE_A),
        (5, SOURCE_A),
        (6, SOURCE_B)
    ])

    first_alerts = rule.detect(records)
    second_alerts = rule.detect(records)
    third_alerts = rule.detect(records)

    assert len(first_alerts) == 4

    assert get_alert_trigger_offsets(
        first_alerts, records
    ) == [2, 3, 5, 6]

    assert first_alerts == second_alerts == third_alerts

    assert first_alerts is not second_alerts
    assert second_alerts is not third_alerts

    for first, second, third in zip(
        first_alerts, second_alerts, third_alerts
    ):
        assert first is not second
        assert second is not third
        assert first is not third

        assert first.record_ids is not second.record_ids
        assert second.record_ids is not third.record_ids
        assert first.record_ids is not third.record_ids


def test_independent_rule_instances():
    first_rule = HighConnectionFrequencyRule(3, 10, 100)
    second_rule = HighConnectionFrequencyRule(3, 10, 100)

    records = make_observations(
        5,
        interval_seconds=1
    )

    first_alerts = first_rule.detect(records)
    second_alerts = second_rule.detect(records)

    assert len(first_alerts) == 1
    assert len(second_alerts) == 1

    assert first_alerts == second_alerts

    assert first_alerts[0] is not second_alerts[0]

    assert (
        first_alerts[0].record_ids
        is not second_alerts[0].record_ids
    )


def test_empty_execution_between_nonempty_executions():
    rule = HighConnectionFrequencyRule(3, 10, 5)

    records = make_observations(
        8,
        interval_seconds=1
    )

    first_alerts = rule.detect(records)
    empty_alerts = rule.detect([])
    second_alerts = rule.detect(records)

    assert len(first_alerts) == 2
    assert empty_alerts == []
    assert first_alerts == second_alerts

    assert get_alert_trigger_offsets(
        second_alerts, records
    ) == [2, 7]


def test_complex_detection_input_preservation():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_B),
        (2, SOURCE_A),
        (3, SOURCE_B),
        (4, SOURCE_A),
        (5, SOURCE_B),
        (20, SOURCE_A),
        (21, SOURCE_B),
        (22, SOURCE_A),
        (23, SOURCE_B)
    ])

    original_records = deepcopy(records)

    original_record_objects = list(records)

    original_connection_objects = [
        record.connection for record in records
    ]

    rule = HighConnectionFrequencyRule(2, 5, 5)

    alerts = rule.detect(records)

    assert len(alerts) == 4

    assert get_alert_trigger_offsets(
        alerts, records
    ) == [2, 3, 22, 23]

    assert records == original_records

    assert all(
        current is original
        for current, original in zip(
            records, original_record_objects
        )
    )

    assert all(
        record.connection is original_connection
        for record, original_connection in zip(
            records, original_connection_objects
        )
    )


def test_mixed_missing_connections_state_preservation():
    records = make_source_observations([
        (0, SOURCE_A),
        (1, SOURCE_A),
        (2, SOURCE_A),
        (3, SOURCE_B),
        (4, SOURCE_B),
        (5, SOURCE_B)
    ])

    records[1].connection = None
    records[4].connection = None

    original_records = deepcopy(records)

    rule = HighConnectionFrequencyRule(2, 10, 5)

    alerts = rule.detect(records)

    assert len(alerts) == 2

    assert [
        alert.record_ids for alert in alerts
    ] == [
        ["TEST:1", "TEST:3"],
        ["TEST:4", "TEST:6"]
    ]

    assert records == original_records

    assert rule.detect(records) == alerts


if __name__ == "__main__":
    run_tests(globals())