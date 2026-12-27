from contextlib import ExitStack
from unittest.mock import patch
from copy import deepcopy
from datetime import datetime, timedelta, timezone

from config import get_default_config
from detection_engine import DetectionEngine
from main import initialise_rules, RECOGNISED_RULES
from models import DetectionResult

from tests.fixtures import make_record
from tests.rule_reference import EXPECTED_RULE_ORDER
from tests.runner import run_tests

from detection_reporter import (
    generate_detection_statistics,
    format_detection_report,
)

from tests.coverage_expectations import (
    expected_rule_coverage,
)

from tests.report_assertions import (
    get_section,
    assert_field,
    assert_evidence,
)

BASE_TIMESTAMP = datetime(
    2026, 1, 1, 12, 0,
    tzinfo=timezone.utc,
)

PORT_RULE_ID = "UNUSUAL_DST_PORT"
FREQUENCY_RULE_ID = "HIGH_CONNECTION_FREQUENCY"
DIVERSITY_RULE_ID = "DESTINATION_DIVERSITY"

THREE_RULE_IDS = frozenset({
    PORT_RULE_ID,
    FREQUENCY_RULE_ID,
    DIVERSITY_RULE_ID,
})

EXPECTED_RECORD_IDS = (
    "TEST:1",
    "TEST:2",
    "TEST:3",
)

FAILURE_SPECIFICATIONS = {
    PORT_RULE_ID: (
        RuntimeError,
        "Simulated unusual port rule failure",
    ),
    FREQUENCY_RULE_ID: (
        ValueError,
        "Simulated frequency rule failure",
    ),
    DIVERSITY_RULE_ID: (
        TypeError,
        "Simulated diversity rule failure",
    ),
}


def make_three_rule_config():
    config = get_default_config()

    config.enabled_rules = set(THREE_RULE_IDS)

    config.unusual_port.common_tcp_ports = {
        22, 80, 443, 8000, 8080
    }

    config.unusual_port.common_udp_ports = {53}

    config.high_connection_frequency.connection_threshold = 3
    config.high_connection_frequency.window_seconds = 5
    config.high_connection_frequency.cooldown_seconds = 5

    config.destination_diversity.diversity_threshold = 3
    config.destination_diversity.window_seconds = 5
    config.destination_diversity.cooldown_seconds = 5

    return config


def make_three_rule_records():
    records = []

    destinations = (
        ("192.0.2.10", 443),
        ("192.0.2.20", 8443),
        ("192.0.2.30", 443),
    )

    for index, (dst_ip, dst_port) in enumerate(destinations):

        record = make_record(
            EXPECTED_RECORD_IDS[index]
        )

        record.connection.timestamp = (
            BASE_TIMESTAMP
            + timedelta(seconds=index)
        )

        record.connection.src_ip = "192.168.1.10"
        record.connection.dst_ip = dst_ip
        record.connection.dst_port = dst_port
        record.connection.protocol = "TCP"

        records.append(record)

    return records


def execute_three_rules(records, config=None):
    if config is None:
        config = make_three_rule_config()

    rules, initialisation_failures = initialise_rules(config)
    assert initialisation_failures == []
    engine = DetectionEngine(rules)

    alerts, failures = engine.detect(records)

    return DetectionResult(
        alerts=alerts,
        failures=failures,
        eligible_record_count=len(records),
        supported_rule_ids=RECOGNISED_RULES.copy(),
        enabled_rule_ids=config.enabled_rules.copy(),
    )

def make_detection_outcome_config(
    port_alert,
    frequency_alert,
    diversity_alert,
):
    config = make_three_rule_config()

    if not port_alert:
        config.unusual_port.common_tcp_ports.add(8443)

    config.high_connection_frequency.connection_threshold = (
        3 if frequency_alert else 4
    )

    config.destination_diversity.diversity_threshold = (
        3 if diversity_alert else 4
    )

    return config


def assert_detection_outcome(
    port_alert,
    frequency_alert,
    diversity_alert,
    expected_rule_ids,
):
    config = make_detection_outcome_config(
        port_alert,
        frequency_alert,
        diversity_alert,
    )

    records = make_three_rule_records()

    result = execute_three_rules(records, config)

    assert result.enabled_rule_ids == THREE_RULE_IDS
    assert result.eligible_record_count == 3
    assert result.failures == []

    assert [
        alert.rule_id
        for alert in result.alerts
    ] == expected_rule_ids

    assert len(result.alerts) == len(expected_rule_ids)

    return result

def execute_three_rules_with_failures(
    failed_rule_ids,
    records=None,
):
    if records is None:
        records = make_three_rule_records()

    config = make_three_rule_config()
    rules, initialisation_failures = initialise_rules(config)
    assert initialisation_failures == []
    engine = DetectionEngine(rules)

    detect_mocks = {}

    with ExitStack() as stack:

        for rule in rules:

            if rule.rule_id in failed_rule_ids:

                exception_type, message = (
                    FAILURE_SPECIFICATIONS[rule.rule_id]
                )

                detect_mock = stack.enter_context(
                    patch.object(
                        rule,
                        "detect",
                        side_effect=exception_type(message),
                    )
                )

            else:

                detect_mock = stack.enter_context(
                    patch.object(
                        rule,
                        "detect",
                        wraps=rule.detect,
                    )
                )

            detect_mocks[rule.rule_id] = detect_mock

        alerts, failures = engine.detect(records)

        for detect_mock in detect_mocks.values():
            detect_mock.assert_called_once_with(records)

    return DetectionResult(
        alerts=alerts,
        failures=failures,
        eligible_record_count=len(records),
        supported_rule_ids=RECOGNISED_RULES.copy(),
        enabled_rule_ids=config.enabled_rules.copy(),
    )

def assert_failure_outcome(
    failed_rule_ids,
    expected_alert_rule_ids,
    expected_failure_rule_ids,
):
    result = execute_three_rules_with_failures(
        failed_rule_ids
    )

    assert result.enabled_rule_ids == THREE_RULE_IDS
    assert result.eligible_record_count == 3

    assert [
        alert.rule_id
        for alert in result.alerts
    ] == expected_alert_rule_ids

    assert [
        failure.rule_id
        for failure in result.failures
    ] == expected_failure_rule_ids

    assert len(result.alerts) == len(
        expected_alert_rule_ids
    )

    assert len(result.failures) == len(
        expected_failure_rule_ids
    )

    assert all(
        failure.stage == "EXECUTION"
        for failure in result.failures
    )

    return result

def make_three_rule_report(
    result,
    show_details=False,
):
    statistics = generate_detection_statistics(result)

    return format_detection_report(
        statistics,
        result,
        show_alert_details=show_details,
    )


def assert_three_rule_coverage(
    statistics,
    enabled_rule_ids,
    expected_failed_rule_ids,
):
    expected = expected_rule_coverage(
        RECOGNISED_RULES,
        enabled_rule_ids,
        expected_failed_rule_ids,
    )

    assert statistics["rules"] == expected


def get_three_rule_alert_blocks(report):
    section = get_section(
        report,
        "INDIVIDUAL ALERTS",
    )

    blocks = []
    current_block = []

    for line in section.splitlines():

        if line.strip().startswith("Alert ID:"):

            if current_block:
                blocks.append(
                    "\n".join(current_block).strip()
                )

            current_block = [line]

        elif current_block:
            current_block.append(line)

    if current_block:
        blocks.append(
            "\n".join(current_block).strip()
        )

    return blocks


def make_reusable_three_rule_engine(config=None):
    if config is None:
        config = make_three_rule_config()

    rules, initialisation_failures = initialise_rules(config)
    assert initialisation_failures == []
    engine = DetectionEngine(rules)

    return engine, rules


def make_common_port_records():
    records = make_three_rule_records()

    for record in records:
        record.connection.dst_port = 443

    return records


def make_second_batch(records):
    second_batch = deepcopy(records)

    for index, record in enumerate(
        second_batch,
        start=1,
    ):
        record.record_id = f"SECOND:{index}"

        record.connection.timestamp += timedelta(
            seconds=2
        )

    return second_batch

def test_three_rule_initialisation():
    config = make_three_rule_config()

    rules, initialisation_failures = initialise_rules(config)
    assert initialisation_failures == []

    assert len(rules) == 3

    assert [rule.rule_id for rule in rules] == [
        PORT_RULE_ID,
        FREQUENCY_RULE_ID,
        DIVERSITY_RULE_ID,
    ]


def test_three_rule_initialisation_order():
    config = make_three_rule_config()

    rules, initialisation_failures = initialise_rules(config)
    assert initialisation_failures == []

    expected_order = [
        rule_id
        for rule_id in EXPECTED_RULE_ORDER
        if rule_id in THREE_RULE_IDS
    ]

    assert [
        rule.rule_id for rule in rules
    ] == expected_order


def test_three_rule_engine_execution():
    records = make_three_rule_records()

    result = execute_three_rules(records)

    assert len(result.alerts) == 3
    assert result.failures == []


def test_three_rule_alert_distribution():
    records = make_three_rule_records()

    result = execute_three_rules(records)

    actual_counts = {
        rule_id: sum(
            alert.rule_id == rule_id
            for alert in result.alerts
        )
        for rule_id in THREE_RULE_IDS
    }

    assert actual_counts == {
        PORT_RULE_ID: 1,
        FREQUENCY_RULE_ID: 1,
        DIVERSITY_RULE_ID: 1,
    }

    assert len(result.alerts) == 3


def test_three_rule_alert_order():
    records = make_three_rule_records()

    result = execute_three_rules(records)

    assert [
        alert.rule_id for alert in result.alerts
    ] == [
        PORT_RULE_ID,
        FREQUENCY_RULE_ID,
        DIVERSITY_RULE_ID,
    ]


def test_three_rule_alert_id_sequence():
    records = make_three_rule_records()

    result = execute_three_rules(records)

    assert [
        alert.alert_id for alert in result.alerts
    ] == [
        "ALERT-0001",
        "ALERT-0002",
        "ALERT-0003",
    ]


def test_three_rule_alert_severities():
    records = make_three_rule_records()

    result = execute_three_rules(records)

    assert [
        (alert.rule_id, alert.severity)
        for alert in result.alerts
    ] == [
        (PORT_RULE_ID, "LOW"),
        (FREQUENCY_RULE_ID, "MEDIUM"),
        (DIVERSITY_RULE_ID, "MEDIUM"),
    ]


def test_three_rule_exact_evidence():
    records = make_three_rule_records()

    result = execute_three_rules(records)

    assert [
        (alert.rule_id, alert.record_ids)
        for alert in result.alerts
    ] == [
        (PORT_RULE_ID, ["TEST:2"]),
        (
            FREQUENCY_RULE_ID,
            list(EXPECTED_RECORD_IDS),
        ),
        (
            DIVERSITY_RULE_ID,
            list(EXPECTED_RECORD_IDS),
        ),
    ]


def test_three_rule_first_seen_timestamps():
    records = make_three_rule_records()

    result = execute_three_rules(records)

    assert [
        (alert.rule_id, alert.first_seen)
        for alert in result.alerts
    ] == [
        (
            PORT_RULE_ID,
            BASE_TIMESTAMP + timedelta(seconds=1),
        ),
        (FREQUENCY_RULE_ID, BASE_TIMESTAMP),
        (DIVERSITY_RULE_ID, BASE_TIMESTAMP),
    ]


def test_three_rule_input_records_unchanged():
    records = make_three_rule_records()
    original_records = deepcopy(records)

    result = execute_three_rules(records)

    assert len(result.alerts) == 3
    assert result.failures == []

    assert records == original_records


def test_three_rule_result_metadata():
    records = make_three_rule_records()
    config = make_three_rule_config()

    result = execute_three_rules(records, config)

    assert result.eligible_record_count == 3

    assert (
        result.supported_rule_ids
        == RECOGNISED_RULES
    )

    assert (
        result.enabled_rule_ids
        == THREE_RULE_IDS
    )

    assert (
        result.supported_rule_ids
        is not RECOGNISED_RULES
    )

    assert (
        result.enabled_rule_ids
        is not config.enabled_rules
    )


def test_three_rule_empty_input():
    result = execute_three_rules([])

    assert result.alerts == []
    assert result.failures == []

    assert result.eligible_record_count == 0

    assert (
        result.enabled_rule_ids
        == THREE_RULE_IDS
    )


def test_all_rules_enabled_no_alerts():
    assert_detection_outcome(
        False, False, False,
        [],
    )


def test_all_rules_enabled_port_only_alert():
    assert_detection_outcome(
        True, False, False,
        [PORT_RULE_ID],
    )


def test_all_rules_enabled_frequency_only_alert():
    assert_detection_outcome(
        False, True, False,
        [FREQUENCY_RULE_ID],
    )


def test_all_rules_enabled_diversity_only_alert():
    assert_detection_outcome(
        False, False, True,
        [DIVERSITY_RULE_ID],
    )


def test_all_rules_enabled_port_frequency_alerts():
    assert_detection_outcome(
        True, True, False,
        [
            PORT_RULE_ID,
            FREQUENCY_RULE_ID,
        ],
    )


def test_all_rules_enabled_port_diversity_alerts():
    assert_detection_outcome(
        True, False, True,
        [
            PORT_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
    )


def test_all_rules_enabled_frequency_diversity_alerts():
    assert_detection_outcome(
        False, True, True,
        [
            FREQUENCY_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
    )


def test_all_rules_enabled_all_alerts():
    assert_detection_outcome(
        True, True, True,
        [
            PORT_RULE_ID,
            FREQUENCY_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
    )

def test_repeated_destination_frequency_independence():
    config = make_three_rule_config()
    records = make_three_rule_records()

    for record in records:
        record.connection.dst_ip = "192.0.2.10"
        record.connection.dst_port = 443

    result = execute_three_rules(records, config)

    assert result.failures == []
    assert result.enabled_rule_ids == THREE_RULE_IDS

    assert [
        alert.rule_id
        for alert in result.alerts
    ] == [FREQUENCY_RULE_ID]

    assert result.alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]


def test_distinct_destination_diversity_independence():
    config = make_three_rule_config()
    records = make_three_rule_records()

    config.high_connection_frequency.connection_threshold = 4

    for record in records:
        record.connection.dst_port = 443

    result = execute_three_rules(records, config)

    assert result.failures == []
    assert result.enabled_rule_ids == THREE_RULE_IDS

    assert [
        alert.rule_id
        for alert in result.alerts
    ] == [DIVERSITY_RULE_ID]

    assert result.alerts[0].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]


def test_identical_evidence_preserves_independent_alerts():
    result = assert_detection_outcome(
        False, True, True,
        [
            FREQUENCY_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
    )

    frequency_alert, diversity_alert = result.alerts

    assert frequency_alert.record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]

    assert diversity_alert.record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]

    assert frequency_alert is not diversity_alert

    assert frequency_alert.rule_id != diversity_alert.rule_id

    assert frequency_alert.alert_id != diversity_alert.alert_id


def test_partial_evidence_overlap_preserved():
    result = execute_three_rules(
        make_three_rule_records()
    )

    assert result.failures == []

    alerts_by_rule = {
        alert.rule_id: alert
        for alert in result.alerts
    }

    assert len(result.alerts) == 3
    assert set(alerts_by_rule) == THREE_RULE_IDS

    port_evidence = set(
        alerts_by_rule[PORT_RULE_ID].record_ids
    )

    frequency_evidence = set(
        alerts_by_rule[FREQUENCY_RULE_ID].record_ids
    )

    diversity_evidence = set(
        alerts_by_rule[DIVERSITY_RULE_ID].record_ids
    )

    assert port_evidence == {"TEST:2"}

    assert frequency_evidence == {
        "TEST:1", "TEST:2", "TEST:3"
    }

    assert diversity_evidence == {
        "TEST:1", "TEST:2", "TEST:3"
    }

    assert port_evidence & frequency_evidence == {
        "TEST:2"
    }

    assert port_evidence & diversity_evidence == {
        "TEST:2"
    }

    assert port_evidence < frequency_evidence
    assert port_evidence < diversity_evidence


def test_three_rule_evidence_list_identity():
    result = execute_three_rules(
        make_three_rule_records()
    )

    assert len(result.alerts) == 3
    assert result.failures == []

    port_alert, frequency_alert, diversity_alert = (
        result.alerts
    )

    assert (
        port_alert.record_ids
        is not frequency_alert.record_ids
    )

    assert (
        port_alert.record_ids
        is not diversity_alert.record_ids
    )

    assert (
        frequency_alert.record_ids
        is not diversity_alert.record_ids
    )


def test_three_rule_evidence_mutation_isolation():
    records = make_three_rule_records()
    original_records = deepcopy(records)

    result = execute_three_rules(records)

    assert len(result.alerts) == 3
    assert result.failures == []

    port_alert, frequency_alert, diversity_alert = (
        result.alerts
    )

    frequency_alert.record_ids.append("TEST:EXTRA")

    assert frequency_alert.record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
        "TEST:EXTRA",
    ]

    assert diversity_alert.record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
    ]

    assert port_alert.record_ids == ["TEST:2"]

    assert records == original_records


def test_single_alert_id_without_preceding_alerts():
    result = assert_detection_outcome(
        False, False, True,
        [DIVERSITY_RULE_ID],
    )

    assert [
        alert.alert_id
        for alert in result.alerts
    ] == [
        "ALERT-0001",
    ]


def test_alert_ids_without_intermediate_rule_alert():
    result = assert_detection_outcome(
        True, False, True,
        [
            PORT_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
    )

    assert [
        (alert.rule_id, alert.alert_id)
        for alert in result.alerts
    ] == [
        (PORT_RULE_ID, "ALERT-0001"),
        (DIVERSITY_RULE_ID, "ALERT-0002"),
    ]

def test_three_rules_no_failures():
    assert_failure_outcome(
        set(),
        [
            PORT_RULE_ID,
            FREQUENCY_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
        [],
    )


def test_three_rules_port_failure():
    assert_failure_outcome(
        {PORT_RULE_ID},
        [
            FREQUENCY_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
        [PORT_RULE_ID],
    )


def test_three_rules_frequency_failure():
    assert_failure_outcome(
        {FREQUENCY_RULE_ID},
        [
            PORT_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
        [FREQUENCY_RULE_ID],
    )


def test_three_rules_diversity_failure():
    assert_failure_outcome(
        {DIVERSITY_RULE_ID},
        [
            PORT_RULE_ID,
            FREQUENCY_RULE_ID,
        ],
        [DIVERSITY_RULE_ID],
    )


def test_three_rules_port_frequency_failures():
    assert_failure_outcome(
        {
            PORT_RULE_ID,
            FREQUENCY_RULE_ID,
        },
        [DIVERSITY_RULE_ID],
        [
            PORT_RULE_ID,
            FREQUENCY_RULE_ID,
        ],
    )


def test_three_rules_port_diversity_failures():
    assert_failure_outcome(
        {
            PORT_RULE_ID,
            DIVERSITY_RULE_ID,
        },
        [FREQUENCY_RULE_ID],
        [
            PORT_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
    )


def test_three_rules_frequency_diversity_failures():
    assert_failure_outcome(
        {
            FREQUENCY_RULE_ID,
            DIVERSITY_RULE_ID,
        },
        [PORT_RULE_ID],
        [
            FREQUENCY_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
    )


def test_three_rules_all_failures():
    assert_failure_outcome(
        set(THREE_RULE_IDS),
        [],
        [
            PORT_RULE_ID,
            FREQUENCY_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
    )


def test_port_failure_metadata():
    result = execute_three_rules_with_failures(
        {PORT_RULE_ID}
    )

    assert len(result.failures) == 1

    failure = result.failures[0]

    assert failure.rule_id == PORT_RULE_ID
    assert failure.exception_type == "RuntimeError"

    assert failure.message == (
        "Simulated unusual port rule failure"
    )


def test_frequency_failure_metadata():
    result = execute_three_rules_with_failures(
        {FREQUENCY_RULE_ID}
    )

    assert len(result.failures) == 1

    failure = result.failures[0]

    assert failure.rule_id == FREQUENCY_RULE_ID
    assert failure.exception_type == "ValueError"

    assert failure.message == (
        "Simulated frequency rule failure"
    )


def test_diversity_failure_metadata():
    result = execute_three_rules_with_failures(
        {DIVERSITY_RULE_ID}
    )

    assert len(result.failures) == 1

    failure = result.failures[0]

    assert failure.rule_id == DIVERSITY_RULE_ID
    assert failure.exception_type == "TypeError"

    assert failure.message == (
        "Simulated diversity rule failure"
    )


def test_multiple_failure_metadata_independence():
    result = execute_three_rules_with_failures(
        set(THREE_RULE_IDS)
    )

    assert result.alerts == []
    assert len(result.failures) == 3

    assert [
        (
            failure.rule_id,
            failure.exception_type,
            failure.message,
        )
        for failure in result.failures
    ] == [
        (
            PORT_RULE_ID,
            "RuntimeError",
            "Simulated unusual port rule failure",
        ),
        (
            FREQUENCY_RULE_ID,
            "ValueError",
            "Simulated frequency rule failure",
        ),
        (
            DIVERSITY_RULE_ID,
            "TypeError",
            "Simulated diversity rule failure",
        ),
    ]

    assert len({
        id(failure)
        for failure in result.failures
    }) == 3


def test_alert_ids_after_first_rule_failure():
    result = execute_three_rules_with_failures(
        {PORT_RULE_ID}
    )

    assert [
        (alert.rule_id, alert.alert_id)
        for alert in result.alerts
    ] == [
        (FREQUENCY_RULE_ID, "ALERT-0001"),
        (DIVERSITY_RULE_ID, "ALERT-0002"),
    ]


def test_alert_ids_after_intermediate_rule_failure():
    result = execute_three_rules_with_failures(
        {FREQUENCY_RULE_ID}
    )

    assert [
        (alert.rule_id, alert.alert_id)
        for alert in result.alerts
    ] == [
        (PORT_RULE_ID, "ALERT-0001"),
        (DIVERSITY_RULE_ID, "ALERT-0002"),
    ]


def test_alert_id_after_two_rule_failures():
    result = execute_three_rules_with_failures(
        {
            PORT_RULE_ID,
            FREQUENCY_RULE_ID,
        }
    )

    assert [
        (alert.rule_id, alert.alert_id)
        for alert in result.alerts
    ] == [
        (DIVERSITY_RULE_ID, "ALERT-0001"),
    ]


def test_successful_evidence_preserved_after_failure():
    result = execute_three_rules_with_failures(
        {FREQUENCY_RULE_ID}
    )

    assert [
        (alert.rule_id, alert.record_ids)
        for alert in result.alerts
    ] == [
        (PORT_RULE_ID, ["TEST:2"]),
        (
            DIVERSITY_RULE_ID,
            ["TEST:1", "TEST:2", "TEST:3"],
        ),
    ]


def test_successful_alert_properties_after_failure():
    result = execute_three_rules_with_failures(
        {PORT_RULE_ID}
    )

    assert [
        (
            alert.rule_id,
            alert.severity,
            alert.first_seen,
        )
        for alert in result.alerts
    ] == [
        (
            FREQUENCY_RULE_ID,
            "MEDIUM",
            BASE_TIMESTAMP,
        ),
        (
            DIVERSITY_RULE_ID,
            "MEDIUM",
            BASE_TIMESTAMP,
        ),
    ]


def test_input_records_unchanged_after_failures():
    records = make_three_rule_records()
    original_records = deepcopy(records)

    result = execute_three_rules_with_failures(
        {
            PORT_RULE_ID,
            FREQUENCY_RULE_ID,
        },
        records,
    )

    assert len(result.alerts) == 1
    assert len(result.failures) == 2

    assert result.alerts[0].rule_id == DIVERSITY_RULE_ID

    assert records == original_records


def test_engine_recovers_after_temporary_rule_failure():
    records = make_three_rule_records()

    rules, initialisation_failures = initialise_rules(
        make_three_rule_config()
    )

    assert initialisation_failures == []

    engine = DetectionEngine(rules)

    frequency_rule = next(
        rule
        for rule in rules
        if rule.rule_id == FREQUENCY_RULE_ID
    )

    with patch.object(
        frequency_rule,
        "detect",
        side_effect=RuntimeError(
            "Temporary frequency failure"
        ),
    ):
        first_alerts, first_failures = (
            engine.detect(records)
        )

    assert [
        (alert.rule_id, alert.alert_id)
        for alert in first_alerts
    ] == [
        (PORT_RULE_ID, "ALERT-0001"),
        (DIVERSITY_RULE_ID, "ALERT-0002"),
    ]

    assert len(first_failures) == 1

    assert (
        first_failures[0].rule_id
        == FREQUENCY_RULE_ID
    )

    second_alerts, second_failures = (
        engine.detect(records)
    )

    assert second_failures == []

    assert [
        (alert.rule_id, alert.alert_id)
        for alert in second_alerts
    ] == [
        (PORT_RULE_ID, "ALERT-0003"),
        (FREQUENCY_RULE_ID, "ALERT-0004"),
        (DIVERSITY_RULE_ID, "ALERT-0005"),
    ]

    assert [
        alert.record_ids
        for alert in second_alerts
    ] == [
        ["TEST:2"],
        ["TEST:1", "TEST:2", "TEST:3"],
        ["TEST:1", "TEST:2", "TEST:3"],
    ]


def test_engine_recovers_after_complete_rule_failure():
    records = make_three_rule_records()

    rules, initialisation_failures = initialise_rules(
        make_three_rule_config()
    )

    assert initialisation_failures == []

    engine = DetectionEngine(rules)

    with ExitStack() as stack:

        for rule in rules:

            stack.enter_context(
                patch.object(
                    rule,
                    "detect",
                    side_effect=RuntimeError(
                        "Temporary rule failure"
                    ),
                )
            )

        first_alerts, first_failures = (
            engine.detect(records)
        )

    assert first_alerts == []

    assert [
        failure.rule_id
        for failure in first_failures
    ] == [
        PORT_RULE_ID,
        FREQUENCY_RULE_ID,
        DIVERSITY_RULE_ID,
    ]

    second_alerts, second_failures = (
        engine.detect(records)
    )

    assert second_failures == []

    assert [
        (alert.rule_id, alert.alert_id)
        for alert in second_alerts
    ] == [
        (PORT_RULE_ID, "ALERT-0001"),
        (FREQUENCY_RULE_ID, "ALERT-0002"),
        (DIVERSITY_RULE_ID, "ALERT-0003"),
    ]


def test_three_rule_completed_execution_statistics():
    result = execute_three_rules(
        make_three_rule_records()
    )

    statistics = generate_detection_statistics(result)

    assert statistics["execution"] == {
        "status": "COMPLETED",
        "eligible_records": 3,
    }


def test_three_rule_successful_coverage_statistics():
    result = execute_three_rules(
        make_three_rule_records()
    )

    statistics = generate_detection_statistics(result)

    assert_three_rule_coverage(
        statistics,
        THREE_RULE_IDS,
        set(),
    )


def test_three_rule_total_alert_statistics():
    result = execute_three_rules(
        make_three_rule_records()
    )

    statistics = generate_detection_statistics(result)

    assert statistics["alerts"]["total"] == 3


def test_three_rule_severity_statistics():
    result = execute_three_rules(
        make_three_rule_records()
    )

    statistics = generate_detection_statistics(result)

    assert statistics["alerts"]["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 2,
        "LOW": 1,
    }


def test_three_rule_per_rule_statistics():
    result = execute_three_rules(
        make_three_rule_records()
    )

    statistics = generate_detection_statistics(result)

    assert statistics["alerts"]["by_rule"] == {
        PORT_RULE_ID: 1,
        FREQUENCY_RULE_ID: 1,
        DIVERSITY_RULE_ID: 1,
    }


def test_three_rule_single_failure_statistics():
    result = execute_three_rules_with_failures(
        {FREQUENCY_RULE_ID}
    )

    statistics = generate_detection_statistics(result)

    assert statistics["execution"]["status"] == "PARTIAL"

    assert_three_rule_coverage(
        statistics,
        THREE_RULE_IDS,
        {FREQUENCY_RULE_ID},
    )

    assert statistics["alerts"]["total"] == 2

    assert statistics["alerts"]["by_rule"] == {
        PORT_RULE_ID: 1,
        FREQUENCY_RULE_ID: 0,
        DIVERSITY_RULE_ID: 1,
    }

    assert statistics["alerts"]["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 1,
        "LOW": 1,
    }


def test_three_rule_double_failure_statistics():
    failed_rule_ids = {
        FREQUENCY_RULE_ID,
        DIVERSITY_RULE_ID,
    }

    result = execute_three_rules_with_failures(
        failed_rule_ids
    )

    statistics = generate_detection_statistics(result)

    assert statistics["execution"]["status"] == "PARTIAL"

    assert_three_rule_coverage(
        statistics,
        THREE_RULE_IDS,
        failed_rule_ids,
    )

    assert statistics["alerts"]["total"] == 1

    assert statistics["alerts"]["by_rule"] == {
        PORT_RULE_ID: 1,
        FREQUENCY_RULE_ID: 0,
        DIVERSITY_RULE_ID: 0,
    }

    assert statistics["alerts"]["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 1,
    }


def test_three_rule_complete_failure_statistics():
    result = execute_three_rules_with_failures(
        set(THREE_RULE_IDS)
    )

    statistics = generate_detection_statistics(result)

    assert statistics["execution"] == {
        "status": "FAILED",
        "eligible_records": 3,
    }

    assert_three_rule_coverage(
        statistics,
        THREE_RULE_IDS,
        THREE_RULE_IDS,
    )

    assert statistics["alerts"]["total"] == 0

    assert statistics["alerts"]["by_rule"] == {
        PORT_RULE_ID: 0,
        FREQUENCY_RULE_ID: 0,
        DIVERSITY_RULE_ID: 0,
    }

    assert statistics["alerts"]["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }


def test_three_rule_no_alerts_completed_statistics():
    result = assert_detection_outcome(
        False, False, False,
        [],
    )

    statistics = generate_detection_statistics(result)

    assert statistics["execution"]["status"] == "COMPLETED"

    assert_three_rule_coverage(
        statistics,
        THREE_RULE_IDS,
        set(),
    )

    assert statistics["alerts"]["total"] == 0

    assert statistics["alerts"]["by_rule"] == {
        PORT_RULE_ID: 0,
        FREQUENCY_RULE_ID: 0,
        DIVERSITY_RULE_ID: 0,
    }


def test_three_rule_empty_input_statistics():
    result = execute_three_rules([])

    statistics = generate_detection_statistics(result)

    assert statistics["execution"] == {
        "status": "COMPLETED",
        "eligible_records": 0,
    }

    assert_three_rule_coverage(
        statistics,
        THREE_RULE_IDS,
        set(),
    )

    assert statistics["alerts"]["total"] == 0

    assert statistics["affected_records"] == {
        "count": 0,
        "percentage": 0.0,
    }


def test_three_rule_disabled_detection_statistics():
    config = make_three_rule_config()
    config.enabled_rules = set()

    rules, initialisation_failures = initialise_rules(config)
    assert initialisation_failures == []

    assert rules == []

    result = DetectionResult(
        alerts=[],
        failures=[],
        eligible_record_count=3,
        supported_rule_ids=RECOGNISED_RULES.copy(),
        enabled_rule_ids=config.enabled_rules.copy(),
    )

    statistics = generate_detection_statistics(result)

    assert statistics["execution"] == {
        "status": "DISABLED",
        "eligible_records": 3,
    }

    assert_three_rule_coverage(
        statistics,
        set(),
        set(),
    )

    assert statistics["alerts"]["total"] == 0
    assert statistics["alerts"]["by_rule"] == {}

    assert statistics["affected_records"] == {
        "count": 0,
        "percentage": 0.0,
    }


def test_three_rule_overlapping_affected_records():
    result = execute_three_rules(
        make_three_rule_records()
    )

    statistics = generate_detection_statistics(result)

    total_references = sum(
        len(alert.record_ids)
        for alert in result.alerts
    )

    assert total_references == 7

    assert statistics["affected_records"] == {
        "count": 3,
        "percentage": 100.0,
    }


def test_identical_evidence_affected_records():
    result = assert_detection_outcome(
        False, True, True,
        [
            FREQUENCY_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
    )

    statistics = generate_detection_statistics(result)

    assert sum(
        len(alert.record_ids)
        for alert in result.alerts
    ) == 6

    assert statistics["affected_records"] == {
        "count": 3,
        "percentage": 100.0,
    }


def test_partial_overlap_affected_records():
    result = assert_detection_outcome(
        True, False, True,
        [
            PORT_RULE_ID,
            DIVERSITY_RULE_ID,
        ],
    )

    statistics = generate_detection_statistics(result)

    assert sum(
        len(alert.record_ids)
        for alert in result.alerts
    ) == 4

    assert statistics["affected_records"] == {
        "count": 3,
        "percentage": 100.0,
    }


def test_port_only_affected_record_percentage():
    result = assert_detection_outcome(
        True, False, False,
        [PORT_RULE_ID],
    )

    statistics = generate_detection_statistics(result)

    affected = statistics["affected_records"]

    assert affected["count"] == 1

    assert abs(
        affected["percentage"] - (100 / 3)
    ) < 1e-9


def test_complete_failure_affected_records():
    result = execute_three_rules_with_failures(
        set(THREE_RULE_IDS)
    )

    statistics = generate_detection_statistics(result)

    assert statistics["affected_records"] == {
        "count": 0,
        "percentage": 0.0,
    }


def test_three_rule_summary_execution_and_coverage():
    result = execute_three_rules(
        make_three_rule_records()
    )

    report = make_three_rule_report(result)

    execution = get_section(
        report,
        "DETECTION EXECUTION",
    )

    assert_field(
        execution,
        "Execution status:",
        "COMPLETED",
    )

    assert_field(
        execution,
        "Eligible records:",
        3,
    )

    coverage = get_section(
        report,
        "RULE COVERAGE",
    )

    expected = expected_rule_coverage(
        RECOGNISED_RULES,
        THREE_RULE_IDS,
        set(),
    )

    for key, value in expected.items():

        label = f"{key.capitalize()} rules:"

        assert_field(
            coverage,
            label,
            value,
        )


def test_three_rule_summary_alert_distribution():
    result = execute_three_rules(
        make_three_rule_records()
    )

    report = make_three_rule_report(result)

    summary = get_section(
        report,
        "ALERT SUMMARY",
    )

    assert_field(summary, "Total alerts:", 3)
    assert_field(summary, "CRITICAL:", 0)
    assert_field(summary, "HIGH:", 0)
    assert_field(summary, "MEDIUM:", 2)
    assert_field(summary, "LOW:", 1)

    by_rule = get_section(
        report,
        "ALERTS BY RULE",
    )

    assert_field(by_rule, PORT_RULE_ID, 1)
    assert_field(by_rule, FREQUENCY_RULE_ID, 1)
    assert_field(by_rule, DIVERSITY_RULE_ID, 1)


def test_three_rule_summary_affected_records():
    result = execute_three_rules(
        make_three_rule_records()
    )

    report = make_three_rule_report(result)

    affected = get_section(
        report,
        "AFFECTED RECORDS",
    )

    assert_field(
        affected,
        "Unique affected records:",
        "3/3",
    )

    assert_field(
        affected,
        "Affected percentage:",
        "100.00%",
    )


def test_three_rule_summary_percentage_rounding():
    result = assert_detection_outcome(
        True, False, False,
        [PORT_RULE_ID],
    )

    report = make_three_rule_report(result)

    affected = get_section(
        report,
        "AFFECTED RECORDS",
    )

    assert_field(
        affected,
        "Unique affected records:",
        "1/3",
    )

    assert_field(
        affected,
        "Affected percentage:",
        "33.33%",
    )


def test_three_rule_individual_alert_details():
    result = execute_three_rules(
        make_three_rule_records()
    )

    report = make_three_rule_report(
        result,
        show_details=True,
    )

    blocks = get_three_rule_alert_blocks(report)

    assert len(blocks) == 3

    expected = [
        (
            "ALERT-0001",
            PORT_RULE_ID,
            "LOW",
            "2026-01-01 12:00:01 UTC",
            ["TEST:2"],
        ),
        (
            "ALERT-0002",
            FREQUENCY_RULE_ID,
            "MEDIUM",
            "2026-01-01 12:00:00 UTC",
            ["TEST:1", "TEST:2", "TEST:3"],
        ),
        (
            "ALERT-0003",
            DIVERSITY_RULE_ID,
            "MEDIUM",
            "2026-01-01 12:00:00 UTC",
            ["TEST:1", "TEST:2", "TEST:3"],
        ),
    ]

    for index, (block, expected_alert) in enumerate(
        zip(blocks, expected)
    ):

        (
            alert_id,
            rule_id,
            severity,
            first_seen,
            record_ids,
        ) = expected_alert

        assert_field(block, "Alert ID:", alert_id)
        assert_field(block, "Rule ID:", rule_id)
        assert_field(block, "Severity:", severity)
        assert_field(block, "First seen:", first_seen)

        assert_field(
            block,
            "Message:",
            result.alerts[index].message,
        )

        assert_evidence(block, record_ids)


def test_three_rule_individual_details_disabled():
    result = execute_three_rules(
        make_three_rule_records()
    )

    report = make_three_rule_report(
        result,
        show_details=False,
    )

    individual = get_section(
        report,
        "INDIVIDUAL ALERTS",
    )

    assert individual.strip() == (
        "Individual alert details are disabled"
    )

    assert get_three_rule_alert_blocks(report) == []

    summary = get_section(
        report,
        "ALERT SUMMARY",
    )

    assert_field(summary, "Total alerts:", 3)


def test_three_rule_failure_visibility_in_both_modes():
    result = execute_three_rules_with_failures(
        {FREQUENCY_RULE_ID}
    )

    summary_report = make_three_rule_report(
        result,
        show_details=False,
    )

    detailed_report = make_three_rule_report(
        result,
        show_details=True,
    )

    summary_failures = get_section(
        summary_report,
        "RULE FAILURES",
    )

    detailed_failures = get_section(
        detailed_report,
        "RULE FAILURES",
    )

    assert summary_failures == detailed_failures

    assert_field(
        summary_failures,
        "Rule ID:",
        FREQUENCY_RULE_ID,
    )

    assert_field(
        summary_failures,
        "Stage:",
        "EXECUTION",
    )

    assert_field(
        summary_failures,
        "Exception type:",
        "ValueError",
    )

    assert_field(
        summary_failures,
        "Message:",
        "Simulated frequency rule failure",
    )

    for report in (summary_report, detailed_report):

        execution = get_section(
            report,
            "DETECTION EXECUTION",
        )

        assert_field(
            execution,
            "Execution status:",
            "PARTIAL",
        )


def test_three_rule_complete_failure_report():
    result = execute_three_rules_with_failures(
        set(THREE_RULE_IDS)
    )

    report = make_three_rule_report(
        result,
        show_details=True,
    )

    execution = get_section(
        report,
        "DETECTION EXECUTION",
    )

    assert_field(
        execution,
        "Execution status:",
        "FAILED",
    )

    summary = get_section(
        report,
        "ALERT SUMMARY",
    )

    assert_field(summary, "Total alerts:", 0)

    individual = get_section(
        report,
        "INDIVIDUAL ALERTS",
    )

    assert individual.strip() == "No alerts generated"

    failures = get_section(
        report,
        "RULE FAILURES",
    )

    failure_blocks = []
    current_block = []

    for line in failures.splitlines():

        if line.strip().startswith("Rule ID:"):

            if current_block:
                failure_blocks.append(
                    "\n".join(current_block).strip()
                )

            current_block = [line]

        elif current_block:
            current_block.append(line)

    if current_block:
        failure_blocks.append(
            "\n".join(current_block).strip()
        )

    assert len(failure_blocks) == 3

    expected = [
        (
            PORT_RULE_ID,
            "RuntimeError",
            "Simulated unusual port rule failure",
        ),
        (
            FREQUENCY_RULE_ID,
            "ValueError",
            "Simulated frequency rule failure",
        ),
        (
            DIVERSITY_RULE_ID,
            "TypeError",
            "Simulated diversity rule failure",
        ),
    ]

    for block, expected_failure in zip(
        failure_blocks,
        expected,
    ):

        rule_id, exception_type, message = (
            expected_failure
        )

        assert_field(block, "Rule ID:", rule_id)
        assert_field(block, "Stage:", "EXECUTION")

        assert_field(
            block,
            "Exception type:",
            exception_type,
        )

        assert_field(
            block,
            "Message:",
            message,
        )


def test_frequency_observations_reset_between_batches():
    config = make_three_rule_config()

    config.destination_diversity.diversity_threshold = 10

    engine, _ = make_reusable_three_rule_engine(
        config
    )

    first_batch = make_common_port_records()[:2]

    second_batch = make_second_batch(first_batch)

    first_alerts, first_failures = engine.detect(
        first_batch
    )

    second_alerts, second_failures = engine.detect(
        second_batch
    )

    assert first_alerts == []
    assert second_alerts == []

    assert first_failures == []
    assert second_failures == []


def test_diversity_observations_reset_between_batches():
    config = make_three_rule_config()

    config.high_connection_frequency.connection_threshold = 10

    engine, _ = make_reusable_three_rule_engine(
        config
    )

    first_batch = make_common_port_records()[:2]

    second_batch = make_second_batch(first_batch)

    second_batch[0].connection.dst_ip = "192.0.2.40"
    second_batch[1].connection.dst_ip = "192.0.2.50"

    first_alerts, first_failures = engine.detect(
        first_batch
    )

    second_alerts, second_failures = engine.detect(
        second_batch
    )

    assert first_alerts == []
    assert second_alerts == []

    assert first_failures == []
    assert second_failures == []


def test_combined_observations_reset_between_batches():
    engine, _ = make_reusable_three_rule_engine()

    first_batch = make_common_port_records()[:2]

    second_batch = make_second_batch(first_batch)

    second_batch[0].connection.dst_ip = "192.0.2.40"
    second_batch[1].connection.dst_ip = "192.0.2.50"

    first_alerts, first_failures = engine.detect(
        first_batch
    )

    second_alerts, second_failures = engine.detect(
        second_batch
    )

    assert first_alerts == []
    assert second_alerts == []

    assert first_failures == []
    assert second_failures == []


def test_second_batch_contains_only_current_evidence():
    engine, _ = make_reusable_three_rule_engine()

    first_batch = make_three_rule_records()

    second_batch = make_second_batch(first_batch)

    first_alerts, first_failures = engine.detect(
        first_batch
    )

    second_alerts, second_failures = engine.detect(
        second_batch
    )

    assert first_failures == []
    assert second_failures == []

    assert len(first_alerts) == 3
    assert len(second_alerts) == 3

    assert [
        (alert.rule_id, alert.record_ids)
        for alert in second_alerts
    ] == [
        (PORT_RULE_ID, ["SECOND:2"]),
        (
            FREQUENCY_RULE_ID,
            ["SECOND:1", "SECOND:2", "SECOND:3"],
        ),
        (
            DIVERSITY_RULE_ID,
            ["SECOND:1", "SECOND:2", "SECOND:3"],
        ),
    ]


def test_frequency_cooldown_resets_between_executions():
    config = make_three_rule_config()

    config.high_connection_frequency.cooldown_seconds = 60

    engine, _ = make_reusable_three_rule_engine(
        config
    )

    records = make_three_rule_records()

    for _ in range(2):
        alerts, failures = engine.detect(records)

        assert failures == []

        frequency_alerts = [
            alert
            for alert in alerts
            if alert.rule_id == FREQUENCY_RULE_ID
        ]

        assert len(frequency_alerts) == 1

        assert frequency_alerts[0].record_ids == [
            "TEST:1",
            "TEST:2",
            "TEST:3",
        ]


def test_diversity_cooldown_resets_between_executions():
    config = make_three_rule_config()

    config.destination_diversity.cooldown_seconds = 60

    engine, _ = make_reusable_three_rule_engine(
        config
    )

    records = make_three_rule_records()

    for _ in range(2):
        alerts, failures = engine.detect(records)

        assert failures == []

        diversity_alerts = [
            alert
            for alert in alerts
            if alert.rule_id == DIVERSITY_RULE_ID
        ]

        assert len(diversity_alerts) == 1

        assert diversity_alerts[0].record_ids == [
            "TEST:1",
            "TEST:2",
            "TEST:3",
        ]


def test_combined_cooldown_state_resets():
    config = make_three_rule_config()

    config.high_connection_frequency.cooldown_seconds = 60
    config.destination_diversity.cooldown_seconds = 60

    engine, _ = make_reusable_three_rule_engine(
        config
    )

    records = make_three_rule_records()

    for _ in range(3):
        alerts, failures = engine.detect(records)

        assert failures == []

        assert [
            alert.rule_id
            for alert in alerts
        ] == [
            PORT_RULE_ID,
            FREQUENCY_RULE_ID,
            DIVERSITY_RULE_ID,
        ]


def test_three_rule_ids_persist_across_executions():
    engine, _ = make_reusable_three_rule_engine()

    records = make_three_rule_records()

    first_alerts, first_failures = engine.detect(
        records
    )

    second_alerts, second_failures = engine.detect(
        records
    )

    assert first_failures == []
    assert second_failures == []

    assert [
        alert.alert_id
        for alert in first_alerts
    ] == [
        "ALERT-0001",
        "ALERT-0002",
        "ALERT-0003",
    ]

    assert [
        alert.alert_id
        for alert in second_alerts
    ] == [
        "ALERT-0004",
        "ALERT-0005",
        "ALERT-0006",
    ]


def test_three_rule_ids_across_multiple_executions():
    engine, _ = make_reusable_three_rule_engine()

    records = make_three_rule_records()

    collected_ids = []

    for _ in range(4):
        alerts, failures = engine.detect(records)

        assert failures == []
        assert len(alerts) == 3

        collected_ids.extend(
            alert.alert_id
            for alert in alerts
        )

    assert collected_ids == [
        f"ALERT-{index:04d}"
        for index in range(1, 13)
    ]


def test_empty_execution_does_not_advance_counter():
    engine, _ = make_reusable_three_rule_engine()

    records = make_three_rule_records()

    first_alerts, first_failures = engine.detect(
        records
    )

    empty_alerts, empty_failures = engine.detect([])

    final_alerts, final_failures = engine.detect(
        records
    )

    assert first_failures == []
    assert len(first_alerts) == 3

    assert empty_alerts == []
    assert empty_failures == []

    assert final_failures == []

    assert [
        alert.alert_id
        for alert in final_alerts
    ] == [
        "ALERT-0004",
        "ALERT-0005",
        "ALERT-0006",
    ]


def test_zero_alert_execution_does_not_advance_counter():
    engine, _ = make_reusable_three_rule_engine()

    records = make_three_rule_records()

    first_alerts, first_failures = engine.detect(
        records
    )

    quiet_records = make_common_port_records()[:1]

    quiet_alerts, quiet_failures = engine.detect(
        quiet_records
    )

    final_alerts, final_failures = engine.detect(
        records
    )

    assert first_failures == []
    assert len(first_alerts) == 3

    assert quiet_alerts == []
    assert quiet_failures == []

    assert final_failures == []

    assert [
        alert.alert_id
        for alert in final_alerts
    ] == [
        "ALERT-0004",
        "ALERT-0005",
        "ALERT-0006",
    ]


def test_separate_engine_identifier_independence():
    first_engine, _ = make_reusable_three_rule_engine()

    second_engine, _ = make_reusable_three_rule_engine()

    records = make_three_rule_records()

    first_engine.detect(records)

    first_alerts, first_failures = (
        first_engine.detect(records)
    )

    second_alerts, second_failures = (
        second_engine.detect(records)
    )

    assert first_failures == []
    assert second_failures == []

    assert [
        alert.alert_id
        for alert in first_alerts
    ] == [
        "ALERT-0004",
        "ALERT-0005",
        "ALERT-0006",
    ]

    assert [
        alert.alert_id
        for alert in second_alerts
    ] == [
        "ALERT-0001",
        "ALERT-0002",
        "ALERT-0003",
    ]


def test_previous_alerts_preserved_after_execution():
    engine, _ = make_reusable_three_rule_engine()

    records = make_three_rule_records()

    first_alerts, first_failures = engine.detect(
        records
    )

    original_alerts = deepcopy(first_alerts)

    second_alerts, second_failures = engine.detect(
        make_second_batch(records)
    )

    assert first_failures == []
    assert second_failures == []

    assert len(first_alerts) == 3
    assert len(second_alerts) == 3

    assert first_alerts == original_alerts


def test_alert_collection_identity_across_executions():
    engine, _ = make_reusable_three_rule_engine()

    records = make_three_rule_records()

    first_alerts, first_failures = engine.detect(
        records
    )

    second_alerts, second_failures = engine.detect(
        records
    )

    assert first_failures == []
    assert second_failures == []

    assert len(first_alerts) == 3
    assert len(second_alerts) == 3

    assert first_alerts is not second_alerts

    for first_alert in first_alerts:
        for second_alert in second_alerts:
            assert first_alert is not second_alert


def test_evidence_identity_across_executions():
    engine, _ = make_reusable_three_rule_engine()

    records = make_three_rule_records()

    first_alerts, first_failures = engine.detect(
        records
    )

    second_alerts, second_failures = engine.detect(
        records
    )

    assert first_failures == []
    assert second_failures == []

    assert len(first_alerts) == 3
    assert len(second_alerts) == 3

    for first_alert in first_alerts:
        for second_alert in second_alerts:

            assert (
                first_alert.record_ids
                is not second_alert.record_ids
            )


def test_later_evidence_mutation_preserves_prior_alerts():
    engine, _ = make_reusable_three_rule_engine()

    records = make_three_rule_records()

    first_alerts, first_failures = engine.detect(
        records
    )

    original_alerts = deepcopy(first_alerts)

    second_alerts, second_failures = engine.detect(
        records
    )

    assert first_failures == []
    assert second_failures == []

    assert len(first_alerts) == 3
    assert len(second_alerts) == 3

    second_alerts[1].record_ids.append("TEST:EXTRA")

    assert first_alerts == original_alerts

    assert second_alerts[1].record_ids == [
        "TEST:1",
        "TEST:2",
        "TEST:3",
        "TEST:EXTRA",
    ]


def test_previous_failures_preserved_after_recovery():
    engine, rules = make_reusable_three_rule_engine()

    records = make_three_rule_records()

    frequency_rule = next(
        rule
        for rule in rules
        if rule.rule_id == FREQUENCY_RULE_ID
    )

    with patch.object(
        frequency_rule,
        "detect",
        side_effect=RuntimeError(
            "Temporary frequency failure"
        ),
    ):
        first_alerts, first_failures = (
            engine.detect(records)
        )

    original_failures = deepcopy(first_failures)
    original_alerts = deepcopy(first_alerts)

    second_alerts, second_failures = (
        engine.detect(records)
    )

    assert len(first_failures) == 1
    assert len(first_alerts) == 2

    assert second_failures == []
    assert len(second_alerts) == 3

    assert first_failures == original_failures
    assert first_alerts == original_alerts

    assert first_failures is not second_failures


def test_rule_instance_state_unchanged_after_repeated_detection():
    engine, rules = make_reusable_three_rule_engine()

    original_rule_states = [
        deepcopy(vars(rule))
        for rule in rules
    ]

    records = make_three_rule_records()

    for _ in range(3):
        alerts, failures = engine.detect(records)

        assert failures == []
        assert len(alerts) == 3

    assert [
        vars(rule)
        for rule in rules
    ] == original_rule_states


def test_configuration_unchanged_after_repeated_detection():
    config = make_three_rule_config()

    original_config = deepcopy(config)

    engine, _ = make_reusable_three_rule_engine(
        config
    )

    records = make_three_rule_records()

    for _ in range(3):
        alerts, failures = engine.detect(records)

        assert failures == []
        assert len(alerts) == 3

    assert config == original_config


def test_input_batches_unchanged_after_repeated_detection():
    engine, _ = make_reusable_three_rule_engine()

    first_batch = make_three_rule_records()

    second_batch = make_second_batch(first_batch)

    original_first_batch = deepcopy(first_batch)
    original_second_batch = deepcopy(second_batch)

    first_alerts, first_failures = engine.detect(
        first_batch
    )

    second_alerts, second_failures = engine.detect(
        second_batch
    )

    assert first_failures == []
    assert second_failures == []

    assert len(first_alerts) == 3
    assert len(second_alerts) == 3

    assert first_batch == original_first_batch
    assert second_batch == original_second_batch

if __name__ == "__main__":
    run_tests(globals())