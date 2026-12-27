import csv

from collections import Counter
from datetime import datetime, timedelta, timezone
from math import isclose

from config import get_default_config
from main import initialise_rules, RECOGNISED_RULES
from models import DetectionResult
from detection_engine import DetectionEngine
from detection_reporter import generate_detection_statistics

from tests.dataset_helpers import (
    PROJECT_ROOT,
    DATASET_PATH,
    get_eligible_records,
)

from tests.coverage_expectations import (
    expected_rule_coverage,
)

from tests.runner import run_tests


RULE_ID = "DESTINATION_DIVERSITY"

GROUND_TRUTH_PATH = (
    PROJECT_ROOT / "tests" / "ground_truth_v1.csv"
)

DIVERSITY_SOURCE = "192.168.1.21"
FREQUENCY_SOURCE = "192.168.1.20"

EXPECTED_DATASET_COUNT = 35

EXPECTED_EVIDENCE_IDS = [
    "network_traffic_v1:30",
    "network_traffic_v1:31",
    "network_traffic_v1:32",
    "network_traffic_v1:33",
]

EXPECTED_TRIGGER_ID = "network_traffic_v1:33"

EXPECTED_FIRST_SEEN = datetime(
    2026, 1, 15, 9, 13, 20,
    tzinfo=timezone.utc,
)

EXPECTED_TRIGGER_TIMESTAMP = datetime(
    2026, 1, 15, 9, 13, 29,
    tzinfo=timezone.utc,
)

def make_diversity_config(
    threshold=5,
    window=5,
    cooldown=5,
):
    config = get_default_config()

    config.data_file_path = str(DATASET_PATH)
    config.enabled_rules = {RULE_ID}

    config.destination_diversity.diversity_threshold = (
        threshold
    )

    config.destination_diversity.window_seconds = (
        window
    )

    config.destination_diversity.cooldown_seconds = (
        cooldown
    )

    return config


def execute_dataset_evaluation(
    threshold=5,
    window=5,
    cooldown=5,
):
    config = make_diversity_config(
        threshold,
        window,
        cooldown,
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
        enabled_rule_ids=config.enabled_rules.copy(),
    )

    return records, result


def get_diversity_scenario(records):
    return [
        record
        for record in records
        if record.connection.src_ip == DIVERSITY_SOURCE
    ]


def get_trigger_ids(alerts):
    return [
        alert.record_ids[-1]
        for alert in alerts
    ]

def calculate_window_diversities(records, window):
    counts = []

    for index, current_record in enumerate(records):
        current = current_record.connection

        window_start = (
            current.timestamp
            - timedelta(seconds=window)
        )

        destinations = {
            record.connection.dst_ip
            for record in records[:index + 1]
            if (
                record.connection.src_ip
                == current.src_ip
                and window_start
                <= record.connection.timestamp
                <= current.timestamp
            )
        }

        counts.append(len(destinations))

    return counts

def calculate_trigger_confusion_matrix(
    records,
    alerts,
    expected_trigger_ids,
):
    all_ids = {
        record.record_id
        for record in records
    }

    assert len(all_ids) == len(records)

    actual_triggers = get_trigger_ids(alerts)
    actual_ids = set(actual_triggers)

    expected_ids = set(expected_trigger_ids)

    assert len(actual_triggers) == len(actual_ids)

    assert actual_ids <= all_ids
    assert expected_ids <= all_ids

    return {
        "TP": len(actual_ids & expected_ids),
        "FP": len(actual_ids - expected_ids),
        "FN": len(expected_ids - actual_ids),
        "TN": len(
            all_ids - (actual_ids | expected_ids)
        ),
    }

def test_diversity_dataset_eligible_count():
    records = get_eligible_records()

    assert len(records) == EXPECTED_DATASET_COUNT

    record_ids = [
        record.record_id
        for record in records
    ]

    assert len(set(record_ids)) == (
        EXPECTED_DATASET_COUNT
    )

    timestamps = [
        record.connection.timestamp
        for record in records
    ]

    assert timestamps == sorted(timestamps)


def test_diversity_ground_truth_annotation():
    assert GROUND_TRUTH_PATH.is_file()

    with GROUND_TRUTH_PATH.open(
        encoding="utf-8-sig",
        newline="",
    ) as file:
        annotations = list(csv.DictReader(file))

    matches = [
        annotation
        for annotation in annotations
        if annotation["scenario"]
        == "sequential destinations"
    ]

    assert len(matches) == 1

    annotation = matches[0]

    assert annotation["source_ip"] == DIVERSITY_SOURCE

    assert annotation["destination_ip"] == (
        "192.168.1.40 through 192.168.1.43"
    )

    assert annotation["expected_observation"] == (
        "Four sequential destinations"
    )

    assert annotation["qualification"] == (
        "Alert depends on rule conditions"
    )


def test_diversity_dataset_source_distribution():
    records = get_eligible_records()

    observed = Counter(
        record.connection.src_ip
        for record in records
    )

    expected = {
        "192.168.1.10": 4,
        "192.168.1.11": 4,
        "192.168.1.12": 5,
        "192.168.1.13": 5,
        "192.168.1.14": 5,
        "192.168.1.15": 2,
        "192.168.1.20": 6,
        "192.168.1.21": 4,
    }

    assert observed == expected


def test_diversity_dataset_scenario_identity():
    records = get_eligible_records()
    scenario = get_diversity_scenario(records)

    assert len(scenario) == 4

    assert [
        record.record_id
        for record in scenario
    ] == EXPECTED_EVIDENCE_IDS

    assert [
        record.connection.dst_ip
        for record in scenario
    ] == [
        "192.168.1.40",
        "192.168.1.41",
        "192.168.1.42",
        "192.168.1.43",
    ]

    assert all(
        record.connection.protocol == "TCP"
        for record in scenario
    )

    assert all(
        record.connection.connection_state == "FAILED"
        for record in scenario
    )


def test_diversity_dataset_scenario_temporal_structure():
    records = get_eligible_records()
    scenario = get_diversity_scenario(records)

    timestamps = [
        record.connection.timestamp
        for record in scenario
    ]

    assert timestamps == [
        EXPECTED_FIRST_SEEN + timedelta(seconds=offset)
        for offset in (0, 3, 6, 9)
    ]

    assert timestamps[-1] == (
        EXPECTED_TRIGGER_TIMESTAMP
    )

    assert (
        timestamps[-1] - timestamps[0]
    ).total_seconds() == 9

def test_diversity_dataset_five_second_distribution():
    records = get_eligible_records()

    counts = calculate_window_diversities(
        records,
        window=5,
    )

    assert len(counts) == EXPECTED_DATASET_COUNT

    assert Counter(counts) == {
        1: 32,
        2: 3,
    }

    assert max(counts) == 2


def test_diversity_dataset_ten_second_distribution():
    records = get_eligible_records()

    counts = calculate_window_diversities(
        records,
        window=10,
    )

    assert len(counts) == EXPECTED_DATASET_COUNT

    assert Counter(counts) == {
        1: 32,
        2: 1,
        3: 1,
        4: 1,
    }

    assert max(counts) == 4


def test_diversity_dataset_source_specific_window_counts():
    records = get_eligible_records()

    for window, expected_scenario_counts in (
        (5, [1, 2, 2, 2]),
        (10, [1, 2, 3, 4]),
    ):
        counts = calculate_window_diversities(
            records,
            window=window,
        )

        scenario_counts = [
            count
            for record, count in zip(records, counts)
            if record.connection.src_ip
            == DIVERSITY_SOURCE
        ]

        assert scenario_counts == (
            expected_scenario_counts
        )

        assert all(
            count == 1
            for record, count in zip(records, counts)
            if record.connection.src_ip
            != DIVERSITY_SOURCE
        )

def test_diversity_evaluation_a_configuration():
    defaults = get_default_config()
    config = make_diversity_config()

    assert config.enabled_rules == {RULE_ID}

    assert (
        config.destination_diversity.diversity_threshold
        == defaults.destination_diversity.diversity_threshold
        == 5
    )

    assert (
        config.destination_diversity.window_seconds
        == defaults.destination_diversity.window_seconds
        == 5
    )

    assert (
        config.destination_diversity.cooldown_seconds
        == defaults.destination_diversity.cooldown_seconds
        == 5
    )

    assert RULE_ID not in defaults.enabled_rules


def test_diversity_evaluation_a_detection_outcome():
    records, result = execute_dataset_evaluation()

    assert len(records) == EXPECTED_DATASET_COUNT

    assert result.eligible_record_count == (
        EXPECTED_DATASET_COUNT
    )

    assert result.enabled_rule_ids == {RULE_ID}
    assert result.alerts == []
    assert result.failures == []


def test_diversity_evaluation_a_statistics():
    records, result = execute_dataset_evaluation()

    statistics = generate_detection_statistics(
        result
    )

    assert statistics["execution"] == {
        "status": "COMPLETED",
        "eligible_records": 35,
    }

    assert statistics["rules"] == (
        expected_rule_coverage(
            RECOGNISED_RULES,
            {RULE_ID},
            set(),
        )
    )

    assert statistics["alerts"]["total"] == 0

    assert statistics["alerts"]["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }

    assert statistics["alerts"]["by_rule"] == {
        RULE_ID: 0,
    }

    assert statistics["affected_records"] == {
        "count": 0,
        "percentage": 0.0,
    }

def test_diversity_evaluation_b_configuration():
    config = make_diversity_config(
        threshold=4,
        window=10,
        cooldown=5,
    )

    assert config.enabled_rules == {RULE_ID}

    assert (
        config.destination_diversity.diversity_threshold
        == 4
    )

    assert (
        config.destination_diversity.window_seconds
        == 10
    )

    assert (
        config.destination_diversity.cooldown_seconds
        == 5
    )

    defaults = get_default_config()

    assert (
        defaults.destination_diversity.diversity_threshold
        == 5
    )

    assert (
        defaults.destination_diversity.window_seconds
        == 5
    )

    assert (
        defaults.destination_diversity.cooldown_seconds
        == 5
    )

    assert RULE_ID not in defaults.enabled_rules


def test_diversity_evaluation_b_detection_outcome():
    records, result = execute_dataset_evaluation(
        threshold=4,
        window=10,
        cooldown=5,
    )

    assert len(records) == EXPECTED_DATASET_COUNT

    assert result.eligible_record_count == (
        EXPECTED_DATASET_COUNT
    )

    assert result.enabled_rule_ids == {RULE_ID}

    assert len(result.alerts) == 1
    assert result.failures == []

    alert = result.alerts[0]

    assert alert.alert_id == "ALERT-0001"
    assert alert.rule_id == RULE_ID
    assert alert.severity == "MEDIUM"

    assert alert.message == (
        "High destination diversity detected from "
        "192.168.1.21"
    )


def test_diversity_evaluation_b_exact_evidence():
    records, result = execute_dataset_evaluation(
        threshold=4,
        window=10,
        cooldown=5,
    )

    assert len(result.alerts) == 1

    alert = result.alerts[0]

    assert alert.record_ids == EXPECTED_EVIDENCE_IDS

    records_by_id = {
        record.record_id: record
        for record in records
    }

    evidence = [
        records_by_id[record_id]
        for record_id in alert.record_ids
    ]

    assert {
        record.connection.src_ip
        for record in evidence
    } == {DIVERSITY_SOURCE}

    assert len({
        record.connection.dst_ip
        for record in evidence
    }) == 4

    assert len(set(alert.record_ids)) == 4


def test_diversity_evaluation_b_alert_timestamps():
    records, result = execute_dataset_evaluation(
        threshold=4,
        window=10,
        cooldown=5,
    )

    assert len(result.alerts) == 1

    alert = result.alerts[0]

    assert alert.first_seen == EXPECTED_FIRST_SEEN

    assert get_trigger_ids(result.alerts) == [
        EXPECTED_TRIGGER_ID,
    ]

    records_by_id = {
        record.record_id: record
        for record in records
    }

    trigger = records_by_id[
        alert.record_ids[-1]
    ]

    assert trigger.connection.timestamp == (
        EXPECTED_TRIGGER_TIMESTAMP
    )

    assert (
        trigger.connection.timestamp
        - alert.first_seen
    ).total_seconds() == 9


def test_diversity_evaluation_b_statistics():
    records, result = execute_dataset_evaluation(
        threshold=4,
        window=10,
        cooldown=5,
    )

    statistics = generate_detection_statistics(
        result
    )

    assert statistics["execution"] == {
        "status": "COMPLETED",
        "eligible_records": 35,
    }

    assert statistics["rules"] == (
        expected_rule_coverage(
            RECOGNISED_RULES,
            {RULE_ID},
            set(),
        )
    )

    assert statistics["alerts"]["total"] == 1

    assert statistics["alerts"]["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 1,
        "LOW": 0,
    }

    assert statistics["alerts"]["by_rule"] == {
        RULE_ID: 1,
    }

    affected = statistics["affected_records"]

    assert affected["count"] == 4

    assert isclose(
        affected["percentage"],
        4 / 35 * 100,
        rel_tol=1e-9,
    )

def test_diversity_evaluation_a_policy_agreement():
    records, result = execute_dataset_evaluation()

    matrix = calculate_trigger_confusion_matrix(
        records,
        result.alerts,
        expected_trigger_ids=set(),
    )

    assert matrix == {
        "TP": 0,
        "FP": 0,
        "FN": 0,
        "TN": 35,
    }

    assert sum(matrix.values()) == (
        EXPECTED_DATASET_COUNT
    )


def test_diversity_evaluation_b_policy_agreement():
    records, result = execute_dataset_evaluation(
        threshold=4,
        window=10,
        cooldown=5,
    )

    matrix = calculate_trigger_confusion_matrix(
        records,
        result.alerts,
        expected_trigger_ids={
            EXPECTED_TRIGGER_ID,
        },
    )

    assert matrix == {
        "TP": 1,
        "FP": 0,
        "FN": 0,
        "TN": 34,
    }

    assert sum(matrix.values()) == (
        EXPECTED_DATASET_COUNT
    )

if __name__ == "__main__":
    run_tests(globals())