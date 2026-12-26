from config import get_default_config
from main import RECOGNISED_RULES

from tests.dataset_helpers import (
    DATASET_PATH,
    run_application,
)

from tests.coverage_expectations import (
    expected_rule_coverage,
)

from tests.report_assertions import (
    get_section,
    assert_field,
    assert_evidence,
)

from tests.runner import run_tests


PORT_RULE_ID = "UNUSUAL_DST_PORT"
FREQUENCY_RULE_ID = "HIGH_CONNECTION_FREQUENCY"
DIVERSITY_RULE_ID = "DESTINATION_DIVERSITY"

THREE_RULE_IDS = frozenset({
    PORT_RULE_ID,
    FREQUENCY_RULE_ID,
    DIVERSITY_RULE_ID,
})

EXPECTED_PORT_EVIDENCE = [
    "network_traffic_v1:4",
]

EXPECTED_FREQUENCY_EVIDENCE = [
    f"network_traffic_v1:{index}"
    for index in range(24, 29)
]

EXPECTED_DIVERSITY_EVIDENCE = [
    f"network_traffic_v1:{index}"
    for index in range(30, 34)
]

def make_three_rule_application_config(
    enabled_rules=None,
    show_details=False,
    frequency_threshold=5,
    frequency_window=10,
    frequency_cooldown=5,
    diversity_threshold=4,
    diversity_window=10,
    diversity_cooldown=5,
):
    config = get_default_config()

    config.data_file_path = str(DATASET_PATH)

    config.enabled_rules = (
        set(THREE_RULE_IDS)
        if enabled_rules is None
        else set(enabled_rules)
    )

    config.show_alert_details = show_details

    config.unusual_port.common_tcp_ports = {
        22, 80, 443, 8000, 8080,
    }

    config.unusual_port.common_udp_ports = {53}

    config.high_connection_frequency.connection_threshold = (
        frequency_threshold
    )

    config.high_connection_frequency.window_seconds = (
        frequency_window
    )

    config.high_connection_frequency.cooldown_seconds = (
        frequency_cooldown
    )

    config.destination_diversity.diversity_threshold = (
        diversity_threshold
    )

    config.destination_diversity.window_seconds = (
        diversity_window
    )

    config.destination_diversity.cooldown_seconds = (
        diversity_cooldown
    )

    return config

def execute_application(**config_options):
    config = make_three_rule_application_config(
        **config_options
    )

    return run_application(config)


def split_application_reports(output):
    marker = "NIDS V1.0 DETECTION REPORT"

    assert output.count(marker) == 1

    processing, detection = output.split(
        marker,
        maxsplit=1,
    )

    assert "NIDS V1.0 PROCESSING REPORT" in processing

    return processing, marker + detection


def get_detection_report(output):
    _, detection = split_application_reports(output)

    return detection


def get_individual_alert_blocks(output):
    detection = get_detection_report(output)

    section = get_section(
        detection,
        "INDIVIDUAL ALERTS",
    )

    blocks = []
    current = []

    for line in section.splitlines():
        if line.strip().startswith("Alert ID"):
            if current:
                blocks.append("\n".join(current))

            current = [line]

        elif current:
            current.append(line)

    if current:
        blocks.append("\n".join(current))

    return blocks

def assert_application_rule_coverage(
    output,
    enabled_rule_ids,
    expected_failed_rule_ids=None,
):
    detection = get_detection_report(output)

    coverage = get_section(
        detection,
        "RULE COVERAGE",
    )

    expected = expected_rule_coverage(
        RECOGNISED_RULES,
        set(enabled_rule_ids),
        set(expected_failed_rule_ids or []),
    )

    for key, value in expected.items():
        assert_field(
            coverage,
            f"{key.capitalize()} rules:",
            value,
        )


def assert_application_alert_summary(
    output,
    total,
    critical=0,
    high=0,
    medium=0,
    low=0,
):
    detection = get_detection_report(output)

    summary = get_section(
        detection,
        "ALERT SUMMARY",
    )

    assert_field(summary, "Total alerts:", total)
    assert_field(summary, "CRITICAL:", critical)
    assert_field(summary, "HIGH:", high)
    assert_field(summary, "MEDIUM:", medium)
    assert_field(summary, "LOW:", low)


def assert_application_affected_records(
    output,
    count,
    percentage,
):
    detection = get_detection_report(output)

    affected = get_section(
        detection,
        "AFFECTED RECORDS",
    )

    assert_field(
        affected,
        "Unique affected records:",
        f"{count}/35",
    )

    assert_field(
        affected,
        "Affected percentage:",
        percentage,
    )


def assert_application_alert_details(
    block,
    alert_id,
    rule_id,
    severity,
    first_seen,
    message,
    evidence,
):
    assert_field(block, "Alert ID:", alert_id)
    assert_field(block, "Rule ID:", rule_id)
    assert_field(block, "Severity:", severity)
    assert_field(block, "First seen:", first_seen)
    assert_field(block, "Message:", message)

    assert_evidence(block, evidence)

def test_three_rule_application_execution():
    output = execute_application()

    processing, detection = (
        split_application_reports(output)
    )

    assert processing.strip()
    assert detection.strip()

    execution = get_section(
        detection,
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
        35,
    )


def test_three_rule_application_processing_report():
    output = execute_application()

    processing, _ = split_application_reports(
        output
    )

    ingestion = get_section(
        processing,
        "INGESTION SUMMARY",
    )

    categorisation = get_section(
        processing,
        "RECORD CATEGORISATION",
    )

    eligibility = get_section(
        processing,
        "DETECTION ELIGIBILITY",
    )

    assert_field(ingestion, "Total records:", 35)
    assert_field(ingestion, "Successfully parsed:", 35)
    assert_field(ingestion, "Failed parsing:", 0)

    assert_field(
        categorisation,
        "Valid records:",
        34,
    )

    assert_field(
        categorisation,
        "Warning records:",
        1,
    )

    assert_field(
        categorisation,
        "Invalid records:",
        0,
    )

    assert_field(
        eligibility,
        "Eligible records:",
        "35/35",
    )


def test_detection_configuration_preserves_processing_report():
    enabled_output = execute_application()

    disabled_output = execute_application(
        enabled_rules=set(),
    )

    enabled_processing, _ = (
        split_application_reports(enabled_output)
    )

    disabled_processing, _ = (
        split_application_reports(disabled_output)
    )

    assert enabled_processing == disabled_processing


def test_three_rule_application_no_execution_failures():
    output = execute_application()

    detection = get_detection_report(output)

    failures = get_section(
        detection,
        "RULE EXECUTION FAILURES",
    )

    assert "No rule execution failures" in [
        line.strip()
        for line in failures.splitlines()
    ]

def test_three_rule_application_coverage():
    output = execute_application()

    assert_application_rule_coverage(
        output,
        THREE_RULE_IDS,
    )


def test_three_rule_application_severity_summary():
    output = execute_application()

    assert_application_alert_summary(
        output,
        total=3,
        medium=2,
        low=1,
    )


def test_three_rule_application_alerts_by_rule():
    output = execute_application()

    detection = get_detection_report(output)

    by_rule = get_section(
        detection,
        "ALERTS BY RULE",
    )

    assert_field(by_rule, PORT_RULE_ID, 1)
    assert_field(by_rule, FREQUENCY_RULE_ID, 1)
    assert_field(by_rule, DIVERSITY_RULE_ID, 1)


def test_three_rule_application_affected_records():
    output = execute_application()

    assert_application_affected_records(
        output,
        count=10,
        percentage="28.57%",
    )

def test_three_rule_application_alert_order():
    output = execute_application(
        show_details=True,
    )

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 3

    expected_rules = [
        PORT_RULE_ID,
        FREQUENCY_RULE_ID,
        DIVERSITY_RULE_ID,
    ]

    for index, (block, rule_id) in enumerate(
        zip(blocks, expected_rules),
        start=1,
    ):
        assert_field(
            block,
            "Alert ID:",
            f"ALERT-{index:04d}",
        )

        assert_field(
            block,
            "Rule ID:",
            rule_id,
        )

def test_three_rule_application_port_alert_details():
    output = execute_application(
        show_details=True,
    )

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 3

    assert_application_alert_details(
        blocks[0],
        alert_id="ALERT-0001",
        rule_id=PORT_RULE_ID,
        severity="LOW",
        first_seen="2026-01-15 09:01:15 UTC",
        message="Unusual TCP destination port 8443",
        evidence=EXPECTED_PORT_EVIDENCE,
    )

def test_three_rule_application_frequency_alert_details():
    output = execute_application(
        show_details=True,
    )

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 3

    block = blocks[1]

    assert_field(
        block,
        "Alert ID:",
        "ALERT-0002",
    )

    assert_field(
        block,
        "Rule ID:",
        FREQUENCY_RULE_ID,
    )

    assert_field(
        block,
        "Severity:",
        "MEDIUM",
    )

    assert_field(
        block,
        "First seen:",
        "2026-01-15 09:11:40 UTC",
    )

    assert_evidence(
        block,
        EXPECTED_FREQUENCY_EVIDENCE,
    )

def test_three_rule_application_diversity_alert_details():
    output = execute_application(
        show_details=True,
    )

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 3

    assert_application_alert_details(
        blocks[2],
        alert_id="ALERT-0003",
        rule_id=DIVERSITY_RULE_ID,
        severity="MEDIUM",
        first_seen="2026-01-15 09:13:20 UTC",
        message=(
            "High destination diversity detected from "
            "192.168.1.21"
        ),
        evidence=EXPECTED_DIVERSITY_EVIDENCE,
    )

def test_three_rule_application_detail_visibility():
    hidden_output = execute_application(
        show_details=False,
    )

    visible_output = execute_application(
        show_details=True,
    )

    hidden_detection = get_detection_report(
        hidden_output
    )

    visible_detection = get_detection_report(
        visible_output
    )

    hidden_details = get_section(
        hidden_detection,
        "INDIVIDUAL ALERTS",
    )

    assert hidden_details.strip() == (
        "Individual alert details are disabled"
    )

    assert get_individual_alert_blocks(
        hidden_output
    ) == []

    assert len(
        get_individual_alert_blocks(visible_output)
    ) == 3

    for heading in (
        "DETECTION EXECUTION",
        "RULE COVERAGE",
        "ALERT SUMMARY",
        "ALERTS BY RULE",
        "AFFECTED RECORDS",
        "RULE EXECUTION FAILURES",
    ):
        assert get_section(
            hidden_detection,
            heading,
        ) == get_section(
            visible_detection,
            heading,
        )

def test_application_default_diversity_parameters():
    output = execute_application(
        diversity_threshold=5,
        diversity_window=5,
        diversity_cooldown=5,
    )

    assert_application_rule_coverage(
        output,
        THREE_RULE_IDS,
    )

    assert_application_alert_summary(
        output,
        total=2,
        medium=1,
        low=1,
    )

    assert_application_affected_records(
        output,
        count=6,
        percentage="17.14%",
    )

    detection = get_detection_report(output)

    by_rule = get_section(
        detection,
        "ALERTS BY RULE",
    )

    assert_field(by_rule, PORT_RULE_ID, 1)
    assert_field(by_rule, FREQUENCY_RULE_ID, 1)
    assert_field(by_rule, DIVERSITY_RULE_ID, 0)

def test_application_destination_diversity_only():
    enabled = {DIVERSITY_RULE_ID}

    output = execute_application(
        enabled_rules=enabled,
        show_details=True,
    )

    assert_application_rule_coverage(
        output,
        enabled,
    )

    assert_application_alert_summary(
        output,
        total=1,
        medium=1,
    )

    assert_application_affected_records(
        output,
        count=4,
        percentage="11.43%",
    )

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 1

    assert_application_alert_details(
        blocks[0],
        alert_id="ALERT-0001",
        rule_id=DIVERSITY_RULE_ID,
        severity="MEDIUM",
        first_seen="2026-01-15 09:13:20 UTC",
        message=(
            "High destination diversity detected from "
            "192.168.1.21"
        ),
        evidence=EXPECTED_DIVERSITY_EVIDENCE,
    )

def test_application_both_behavioural_rules():
    enabled = {
        FREQUENCY_RULE_ID,
        DIVERSITY_RULE_ID,
    }

    output = execute_application(
        enabled_rules=enabled,
        show_details=True,
    )

    assert_application_rule_coverage(
        output,
        enabled,
    )

    assert_application_alert_summary(
        output,
        total=2,
        medium=2,
    )

    assert_application_affected_records(
        output,
        count=9,
        percentage="25.71%",
    )

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 2

    assert_field(
        blocks[0],
        "Alert ID:",
        "ALERT-0001",
    )

    assert_field(
        blocks[0],
        "Rule ID:",
        FREQUENCY_RULE_ID,
    )

    assert_evidence(
        blocks[0],
        EXPECTED_FREQUENCY_EVIDENCE,
    )

    assert_field(
        blocks[1],
        "Alert ID:",
        "ALERT-0002",
    )

    assert_field(
        blocks[1],
        "Rule ID:",
        DIVERSITY_RULE_ID,
    )

    assert_evidence(
        blocks[1],
        EXPECTED_DIVERSITY_EVIDENCE,
    )

def test_application_port_and_diversity_rules():
    enabled = {
        PORT_RULE_ID,
        DIVERSITY_RULE_ID,
    }

    output = execute_application(
        enabled_rules=enabled,
        show_details=True,
    )

    assert_application_rule_coverage(
        output,
        enabled,
    )

    assert_application_alert_summary(
        output,
        total=2,
        medium=1,
        low=1,
    )

    assert_application_affected_records(
        output,
        count=5,
        percentage="14.29%",
    )

    blocks = get_individual_alert_blocks(output)

    assert len(blocks) == 2

    assert_field(
        blocks[0],
        "Alert ID:",
        "ALERT-0001",
    )

    assert_field(
        blocks[0],
        "Rule ID:",
        PORT_RULE_ID,
    )

    assert_evidence(
        blocks[0],
        EXPECTED_PORT_EVIDENCE,
    )

    assert_field(
        blocks[1],
        "Alert ID:",
        "ALERT-0002",
    )

    assert_field(
        blocks[1],
        "Rule ID:",
        DIVERSITY_RULE_ID,
    )

    assert_evidence(
        blocks[1],
        EXPECTED_DIVERSITY_EVIDENCE,
    )

def test_three_rule_application_detection_disabled():
    output = execute_application(
        enabled_rules=set(),
        show_details=True,
    )

    detection = get_detection_report(output)

    execution = get_section(
        detection,
        "DETECTION EXECUTION",
    )

    assert_field(
        execution,
        "Execution status:",
        "DISABLED",
    )

    assert_field(
        execution,
        "Eligible records:",
        35,
    )

    assert_application_rule_coverage(
        output,
        set(),
    )

    assert_application_alert_summary(
        output,
        total=0,
    )

    assert_application_affected_records(
        output,
        count=0,
        percentage="0.00%",
    )

    assert get_individual_alert_blocks(
        output
    ) == []

    failures = get_section(
        detection,
        "RULE EXECUTION FAILURES",
    )

    assert "No rule execution failures" in [
        line.strip()
        for line in failures.splitlines()
    ]

def test_three_rule_application_repeated_execution():
    first_output = execute_application(
        show_details=True,
    )

    second_output = execute_application(
        show_details=True,
    )

    assert first_output == second_output

    first_blocks = get_individual_alert_blocks(
        first_output
    )

    second_blocks = get_individual_alert_blocks(
        second_output
    )

    assert len(first_blocks) == 3
    assert len(second_blocks) == 3

    for index, block in enumerate(
        second_blocks,
        start=1,
    ):
        assert_field(
            block,
            "Alert ID:",
            f"ALERT-{index:04d}",
        )


def test_application_configuration_execution_isolation():
    first_output = execute_application(
        show_details=True,
    )

    diversity_output = execute_application(
        enabled_rules={DIVERSITY_RULE_ID},
        show_details=True,
    )

    disabled_output = execute_application(
        enabled_rules=set(),
    )

    final_output = execute_application(
        show_details=True,
    )

    assert first_output == final_output

    assert_application_alert_summary(
        diversity_output,
        total=1,
        medium=1,
    )

    assert_application_alert_summary(
        disabled_output,
        total=0,
    )

    assert_application_alert_summary(
        final_output,
        total=3,
        medium=2,
        low=1,
    )

    defaults = get_default_config()

    assert defaults.enabled_rules == {
        PORT_RULE_ID,
    }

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

if __name__ == "__main__":
    run_tests(globals())