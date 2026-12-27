
import csv

from datetime import datetime, timezone

from config import get_default_config
from main import initialise_rules, RECOGNISED_RULES
from detection_engine import DetectionEngine
from detection_reporter import generate_detection_statistics
from models import DetectionResult

from tests.dataset_helpers import PROJECT_ROOT, DATASET_PATH, get_eligible_records
from tests.runner import run_tests
from tests.coverage_expectations import expected_rule_coverage

GROUND_TRUTH_PATH = (
    PROJECT_ROOT / "tests" / "ground_truth_v1.csv"
)

RULE_ID = "HIGH_CONNECTION_FREQUENCY"

EXPECTED_SOURCE = "192.168.1.20"
EXPECTED_DESTINATION = "203.0.113.30"

EXPECTED_SCENARIO_IDS = [
    f"network_traffic_v1:{index}"
    for index in range(24, 30)
]

EXPECTED_EVIDENCE_IDS = [
    f"network_traffic_v1:{index}"
    for index in range(24, 29)
]

EXPECTED_TRIGGER_ID = "network_traffic_v1:28"

EXPECTED_FIRST_SEEN = datetime(
    2026, 1, 15, 9, 11, 40,
    tzinfo=timezone.utc
)

EXPECTED_TRIGGER_TIME = datetime(
    2026, 1, 15, 9, 11, 48,
    tzinfo=timezone.utc
)


def make_frequency_config(
    threshold=5,
    window=5,
    cooldown=5
):
    config = get_default_config()

    config.data_file_path = str(DATASET_PATH)
    config.enabled_rules = {RULE_ID}

    config.high_connection_frequency.connection_threshold = (
        threshold
    )

    config.high_connection_frequency.window_seconds = (
        window
    )

    config.high_connection_frequency.cooldown_seconds = (
        cooldown
    )

    return config


def execute_dataset_evaluation(
    threshold=5,
    window=5,
    cooldown=5
):
    config = make_frequency_config(
        threshold,
        window,
        cooldown
    )

    records = get_eligible_records()

    rules, initialisation_failures = initialise_rules(config)
    assert initialisation_failures == []
    engine = DetectionEngine(rules)

    alerts, failures = engine.detect(records)

    result = DetectionResult(
        alerts=alerts,
        failures=failures,
        eligible_record_count=len(records),
        supported_rule_ids=RECOGNISED_RULES.copy(),
        enabled_rule_ids=config.enabled_rules.copy()
    )

    return records, result


def get_frequency_scenario(records):
    return [
        record
        for record in records
        if record.connection.src_ip == EXPECTED_SOURCE
    ]


def get_trigger_ids(alerts):
    return [
        alert.record_ids[-1]
        for alert in alerts
    ]


def test_dataset_eligible_record_count():
    records = get_eligible_records()

    assert len(records) == 35

    assert len({
        record.record_id
        for record in records
    }) == 35

    assert all(
        record.connection is not None
        for record in records
    )


def test_frequency_ground_truth_scenario():
    with GROUND_TRUTH_PATH.open(
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:
        scenarios = list(csv.DictReader(file))

    frequency_scenarios = [
        scenario
        for scenario in scenarios
        if scenario["scenario"] == "frequency"
    ]

    assert len(frequency_scenarios) == 1

    scenario = frequency_scenarios[0]

    assert scenario["source_ip"] == EXPECTED_SOURCE

    assert (
        scenario["destination_ip"]
        == EXPECTED_DESTINATION
    )

    assert (
        scenario["expected_observation"]
        == "Six connections over ten seconds"
    )

    assert (
        scenario["qualification"]
        == "Alert depends on threshold"
    )


def test_frequency_scenario_record_identity():
    records = get_eligible_records()

    scenario = get_frequency_scenario(records)

    assert len(scenario) == 6

    assert [
        record.record_id
        for record in scenario
    ] == EXPECTED_SCENARIO_IDS

    assert all(
        record.connection.dst_ip
        == EXPECTED_DESTINATION
        for record in scenario
    )

    assert all(
        record.connection.protocol == "TCP"
        and record.connection.connection_state == "TIMEOUT"
        for record in scenario
    )


def test_frequency_scenario_temporal_structure():
    records = get_eligible_records()

    scenario = get_frequency_scenario(records)

    timestamps = [
        record.connection.timestamp
        for record in scenario
    ]

    assert len(timestamps) == 6
    assert timestamps[0] == EXPECTED_FIRST_SEEN

    offsets = [
        (timestamp - timestamps[0]).total_seconds()
        for timestamp in timestamps
    ]

    assert offsets == [0, 2, 4, 6, 8, 10]


def test_original_configuration_no_frequency_alerts():
    records, result = execute_dataset_evaluation(
        threshold=5,
        window=5,
        cooldown=5
    )

    assert len(records) == 35
    assert result.alerts == []


def test_original_configuration_no_rule_failures():
    _, result = execute_dataset_evaluation(
        threshold=5,
        window=5,
        cooldown=5
    )

    assert result.failures == []
    assert result.enabled_rule_ids == {RULE_ID}


def test_original_configuration_independent_window_counts():
    records = get_eligible_records()

    window_counts = []

    for index, trigger in enumerate(records):
        connection = trigger.connection

        count = sum(
            1
            for record in records[:index + 1]
            if (
                record.connection.src_ip
                == connection.src_ip
                and 0 <= (
                    connection.timestamp
                    - record.connection.timestamp
                ).total_seconds() <= 5
            )
        )

        window_counts.append(count)

    assert len(window_counts) == 35
    assert max(window_counts) == 3

    assert window_counts.count(1) == 27
    assert window_counts.count(2) == 4
    assert window_counts.count(3) == 4

    assert all(
        count < 5
        for count in window_counts
    )


def test_positive_configuration_alert_count():
    records, result = execute_dataset_evaluation(
        threshold=5,
        window=10,
        cooldown=5
    )

    assert len(records) == 35
    assert len(result.alerts) == 1
    assert result.failures == []


def test_positive_configuration_alert_metadata():
    _, result = execute_dataset_evaluation(
        window=10
    )

    assert len(result.alerts) == 1

    alert = result.alerts[0]

    assert alert.alert_id == "ALERT-0001"
    assert alert.rule_id == RULE_ID
    assert alert.severity == "MEDIUM"

    assert isinstance(alert.message, str)
    assert alert.message.strip()


def test_positive_configuration_exact_evidence():
    _, result = execute_dataset_evaluation(
        window=10
    )

    assert len(result.alerts) == 1

    alert = result.alerts[0]

    assert alert.record_ids == EXPECTED_EVIDENCE_IDS
    assert len(alert.record_ids) == 5

    assert "network_traffic_v1:29" not in alert.record_ids


def test_positive_configuration_exact_timestamps():
    records, result = execute_dataset_evaluation(
        window=10
    )

    assert len(result.alerts) == 1

    alert = result.alerts[0]

    record_lookup = {
        record.record_id: record
        for record in records
    }

    trigger = record_lookup[alert.record_ids[-1]]

    assert trigger.record_id == EXPECTED_TRIGGER_ID

    assert alert.first_seen == EXPECTED_FIRST_SEEN

    assert (
        trigger.connection.timestamp
        == EXPECTED_TRIGGER_TIME
    )

    assert (
        trigger.connection.timestamp
        - alert.first_seen
    ).total_seconds() == 8


def test_positive_configuration_source_consistency():
    records, result = execute_dataset_evaluation(
        window=10
    )

    assert len(result.alerts) == 1

    record_lookup = {
        record.record_id: record
        for record in records
    }

    evidence = [
        record_lookup[record_id]
        for record_id in result.alerts[0].record_ids
    ]

    assert len(evidence) == 5

    assert all(
        record.connection.src_ip == EXPECTED_SOURCE
        for record in evidence
    )

    assert all(
        record.connection.dst_ip == EXPECTED_DESTINATION
        for record in evidence
    )


def test_positive_configuration_cooldown_effect():
    _, with_cooldown = execute_dataset_evaluation(
        window=10,
        cooldown=5
    )

    _, without_cooldown = execute_dataset_evaluation(
        window=10,
        cooldown=0
    )

    assert with_cooldown.failures == []
    assert without_cooldown.failures == []

    assert len(with_cooldown.alerts) == 1
    assert len(without_cooldown.alerts) == 2

    assert get_trigger_ids(
        with_cooldown.alerts
    ) == [
        "network_traffic_v1:28"
    ]

    assert get_trigger_ids(
        without_cooldown.alerts
    ) == [
        "network_traffic_v1:28",
        "network_traffic_v1:29"
    ]

    assert (
        without_cooldown.alerts[1].record_ids
        == EXPECTED_SCENARIO_IDS
    )


def test_original_configuration_detection_statistics():
    _, result = execute_dataset_evaluation(
        window=5
    )

    stats = generate_detection_statistics(result)

    assert stats["execution"]["status"] == "COMPLETED"

    assert stats["execution"]["eligible_records"] == 35

    assert stats["rules"] == expected_rule_coverage(
        supported_rule_ids=RECOGNISED_RULES,
        enabled_rule_ids={RULE_ID},
        expected_failed_rule_ids=set()
    )

    assert stats["alerts"]["total"] == 0

    assert stats["alerts"]["by_rule"] == {
        RULE_ID: 0
    }

    assert stats["affected_records"]["count"] == 0

    assert (
        stats["affected_records"]["percentage"]
        == 0.0
    )


def test_positive_configuration_detection_statistics():
    _, result = execute_dataset_evaluation(
        window=10
    )

    stats = generate_detection_statistics(result)

    assert stats["execution"]["status"] == "COMPLETED"

    assert stats["execution"]["eligible_records"] == 35

    assert stats["rules"] == expected_rule_coverage(
        supported_rule_ids=RECOGNISED_RULES,
        enabled_rule_ids={RULE_ID},
        expected_failed_rule_ids=set()
    )

    assert stats["alerts"]["total"] == 1

    assert stats["alerts"]["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 1,
        "LOW": 0
    }

    assert stats["alerts"]["by_rule"] == {
        RULE_ID: 1
    }

    assert stats["affected_records"]["count"] == 5

    assert abs(
        stats["affected_records"]["percentage"]
        - (5 / 35 * 100)
    ) < 1e-9


def test_overlapping_frequency_evidence_statistics():
    _, result = execute_dataset_evaluation(
        window=10,
        cooldown=0
    )

    stats = generate_detection_statistics(result)

    assert stats["alerts"]["total"] == 2

    assert stats["alerts"]["by_severity"]["MEDIUM"] == 2

    assert sum(
        len(alert.record_ids)
        for alert in result.alerts
    ) == 11

    assert stats["affected_records"]["count"] == 6

    assert abs(
        stats["affected_records"]["percentage"]
        - (6 / 35 * 100)
    ) < 1e-9


def calculate_trigger_confusion_matrix(
    records,
    expected_trigger_ids,
    alerts
):
    eligible_ids = {
        record.record_id
        for record in records
    }

    expected_ids = set(expected_trigger_ids)

    actual_trigger_ids = get_trigger_ids(alerts)
    actual_ids = set(actual_trigger_ids)

    assert expected_ids.issubset(eligible_ids)
    assert actual_ids.issubset(eligible_ids)

    assert len(actual_trigger_ids) == len(actual_ids)

    return {
        "TP": len(expected_ids & actual_ids),
        "FP": len(actual_ids - expected_ids),
        "FN": len(expected_ids - actual_ids),
        "TN": len(
            eligible_ids - (expected_ids | actual_ids)
        )
    }


def test_original_configuration_ground_truth_comparison():
    records, result = execute_dataset_evaluation(
        window=5
    )

    assert result.failures == []

    matrix = calculate_trigger_confusion_matrix(
        records=records,
        expected_trigger_ids=set(),
        alerts=result.alerts
    )

    assert matrix == {
        "TP": 0,
        "FP": 0,
        "FN": 0,
        "TN": 35
    }

    assert sum(matrix.values()) == 35


def test_positive_configuration_ground_truth_comparison():
    records, result = execute_dataset_evaluation(
        window=10
    )

    assert result.failures == []

    matrix = calculate_trigger_confusion_matrix(
        records=records,
        expected_trigger_ids={EXPECTED_TRIGGER_ID},
        alerts=result.alerts
    )

    assert matrix == {
        "TP": 1,
        "FP": 0,
        "FN": 0,
        "TN": 34
    }

    assert sum(matrix.values()) == 35


if __name__ == "__main__":
    run_tests(globals())