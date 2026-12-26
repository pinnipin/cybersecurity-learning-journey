from copy import deepcopy
from math import isclose

from detection_reporter import generate_detection_statistics
from tests.fixtures import make_alert, make_failure, make_result
from tests.runner import run_tests
from models import RuleFailure

# Test 1: Detection disabled
def test_detection_disabled():
    result = make_result(enabled=set())

    stats = generate_detection_statistics(result)

    assert stats["execution"] == {
        "status": "DISABLED",
        "eligible_records": 10
    }

    assert stats["rules"] == {
        "supported": 3,
        "enabled": 0,
        "disabled": 3,
        "successful": 0,
        "failed": 0
    }

    assert stats["alerts"]["total"] == 0
    assert stats["alerts"]["by_rule"] == {}

    assert stats["affected_records"] == {
        "count": 0,
        "percentage": 0.0
    }


# Test 2: Successful execution without alerts
def test_successful_execution_no_alerts():
    result = make_result()

    stats = generate_detection_statistics(result)

    assert stats["execution"]["status"] == "COMPLETED"

    assert stats["rules"] == {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 2,
        "failed": 0
    }

    assert stats["alerts"] == {
        "total": 0,
        "by_severity": {
            "LOW": 0,
            "MEDIUM": 0,
            "HIGH": 0,
            "CRITICAL": 0
        },
        "by_rule": {
            "RULE_A": 0,
            "RULE_B": 0
        }
    }


# Test 3: Partial rule failure
def test_partial_rule_failure():
    result = make_result(
        alerts=[make_alert(rule_id="RULE_B")],
        failures=[make_failure("RULE_A")]
    )

    stats = generate_detection_statistics(result)

    assert stats["execution"]["status"] == "PARTIAL"
    assert stats["rules"]["successful"] == 1
    assert stats["rules"]["failed"] == 1
    assert stats["alerts"]["total"] == 1

    assert stats["alerts"]["by_rule"] == {
        "RULE_A": 0,
        "RULE_B": 1
    }


# Test 4: Complete rule failure
def test_complete_rule_failure():
    result = make_result(
        failures=[
            make_failure("RULE_A"),
            make_failure("RULE_B")
        ]
    )

    stats = generate_detection_statistics(result)

    assert stats["execution"]["status"] == "FAILED"
    assert stats["rules"]["successful"] == 0
    assert stats["rules"]["failed"] == 2
    assert stats["alerts"]["total"] == 0


# Test 5: Duplicate failure entries
def test_duplicate_failure_entries():
    result = make_result(
        failures=[
            make_failure("RULE_A"),
            make_failure("RULE_A"),
            make_failure("RULE_A")
        ]
    )

    stats = generate_detection_statistics(result)

    assert stats["execution"]["status"] == "PARTIAL"
    assert stats["rules"]["failed"] == 1
    assert stats["rules"]["successful"] == 1


# Test 6: Single alert
def test_single_alert():
    result = make_result(alerts=[make_alert()])

    stats = generate_detection_statistics(result)

    assert stats["alerts"]["total"] == 1

    assert stats["alerts"]["by_severity"] == {
        "LOW": 1,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0
    }

    assert stats["alerts"]["by_rule"] == {
        "RULE_A": 1,
        "RULE_B": 0
    }

    assert stats["affected_records"] == {
        "count": 1,
        "percentage": 10.0
    }


# Test 7: Multiple alerts of the same severity
def test_repeated_severity():
    alerts = [
        make_alert(
            alert_id=f"ALERT-{i:04d}",
            severity="LOW",
            record_ids=[f"RECORD:{i}"]
        )
        for i in range(1, 6)
    ]

    stats = generate_detection_statistics(
        make_result(alerts=alerts)
    )

    assert stats["alerts"]["total"] == 5

    assert stats["alerts"]["by_severity"] == {
        "LOW": 5,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0
    }


# Test 8: All four severity levels
def test_all_severity_levels():
    severities = [
        "LOW", "LOW",
        "MEDIUM",
        "HIGH", "HIGH", "HIGH",
        "CRITICAL"
    ]

    alerts = [
        make_alert(
            alert_id=f"ALERT-{i:04d}",
            severity=severity
        )
        for i, severity in enumerate(severities, 1)
    ]

    stats = generate_detection_statistics(
        make_result(alerts=alerts)
    )

    assert stats["alerts"]["total"] == 7

    assert stats["alerts"]["by_severity"] == {
        "LOW": 2,
        "MEDIUM": 1,
        "HIGH": 3,
        "CRITICAL": 1
    }


# Test 9: Multiple alerts from the same rule
def test_repeated_rule():
    alerts = [
        make_alert(alert_id=f"ALERT-{i:04d}")
        for i in range(1, 5)
    ]

    stats = generate_detection_statistics(
        make_result(alerts=alerts)
    )

    assert stats["alerts"]["total"] == 4

    assert stats["alerts"]["by_rule"] == {
        "RULE_A": 4,
        "RULE_B": 0
    }


# Test 10: Multiple rules generating alerts
def test_multiple_alerting_rules():
    alerts = [
        make_alert("ALERT-0001", "RULE_A"),
        make_alert("ALERT-0002", "RULE_A"),
        make_alert("ALERT-0003", "RULE_B"),
        make_alert("ALERT-0004", "RULE_B"),
        make_alert("ALERT-0005", "RULE_B")
    ]

    stats = generate_detection_statistics(
        make_result(alerts=alerts)
    )

    assert stats["alerts"]["total"] == 5

    assert stats["alerts"]["by_rule"] == {
        "RULE_A": 2,
        "RULE_B": 3
    }

    assert stats["alerts"]["by_severity"]["LOW"] == 5


# Test 11: Enabled rules with zero alerts
def test_zero_alert_rule_categories():
    result = make_result(
        alerts=[make_alert()],
        supported={
            "RULE_A", "RULE_B", "RULE_C", "RULE_D"
        },
        enabled={"RULE_A", "RULE_B", "RULE_C"}
    )

    stats = generate_detection_statistics(result)

    assert stats["alerts"]["by_rule"] == {
        "RULE_A": 1,
        "RULE_B": 0,
        "RULE_C": 0
    }

    assert "RULE_D" not in stats["alerts"]["by_rule"]


# Test 12: Overlapping affected records
def test_overlapping_affected_records():
    alerts = [
        make_alert(
            "ALERT-0001",
            "RULE_A",
            record_ids=["A", "B", "C"]
        ),
        make_alert(
            "ALERT-0002",
            "RULE_B",
            record_ids=["B", "C", "D"]
        ),
        make_alert(
            "ALERT-0003",
            "RULE_A",
            record_ids=["A", "D"]
        )
    ]

    stats = generate_detection_statistics(
        make_result(alerts=alerts)
    )

    assert stats["alerts"]["total"] == 3

    assert stats["affected_records"] == {
        "count": 4,
        "percentage": 40.0
    }


# Test 13: Zero eligible records
def test_zero_eligible_records():
    result = make_result(eligible_count=0)

    stats = generate_detection_statistics(result)

    assert stats["execution"]["status"] == "COMPLETED"
    assert stats["execution"]["eligible_records"] == 0
    assert stats["alerts"]["total"] == 0

    assert stats["affected_records"] == {
        "count": 0,
        "percentage": 0.0
    }


# Test 14: All eligible records affected
def test_all_records_affected():
    result = make_result(
        alerts=[
            make_alert(record_ids=["A", "B", "C"])
        ],
        eligible_count=3
    )

    stats = generate_detection_statistics(result)

    assert stats["affected_records"] == {
        "count": 3,
        "percentage": 100.0
    }


# Test 15: Fractional percentage
def test_fractional_percentage():
    result = make_result(
        alerts=[make_alert()],
        eligible_count=3
    )

    stats = generate_detection_statistics(result)

    assert stats["affected_records"]["count"] == 1

    assert isclose(
        stats["affected_records"]["percentage"],
        100 / 3,
        rel_tol=1e-9
    )


# Test 16: Input preservation
def test_input_preservation():
    result = make_result(
        alerts=[
            make_alert(
                rule_id="RULE_A",
                record_ids=["A", "B"]
            )
        ],
        failures=[make_failure("RULE_B")]
    )

    original = deepcopy(result)

    first_stats = generate_detection_statistics(result)
    second_stats = generate_detection_statistics(result)

    assert result == original
    assert first_stats == second_stats

    # Changing returned statistics must not
    # affect the original result or another report.
    first_stats["alerts"]["by_rule"]["RULE_A"] = 999

    assert result == original
    assert second_stats["alerts"]["by_rule"]["RULE_A"] == 1


# Test 17: Mixed-stage failure statistics
def test_mixed_stage_failure_statistics():
    supported = {
        "UNUSUAL_DST_PORT",
        "HIGH_CONNECTION_FREQUENCY",
        "DESTINATION_DIVERSITY",
        "KNOWN_MALICIOUS_IP",
    }

    initialisation_failure = RuleFailure(
        rule_id="KNOWN_MALICIOUS_IP",
        exception_type="ValueError",
        message="No valid malicious IPs supplied",
        stage="INITIALISATION",
    )

    execution_failure = RuleFailure(
        rule_id="HIGH_CONNECTION_FREQUENCY",
        exception_type="RuntimeError",
        message="Simulated frequency execution failure",
        stage="EXECUTION",
    )

    alert = make_alert(
        alert_id="ALERT-0001",
        rule_id="UNUSUAL_DST_PORT",
        severity="LOW",
        record_ids=["RECORD:1"],
    )

    # Scenario 1: Mixed failures with successful rules.
    result = make_result(
        supported=supported.copy(),
        enabled=supported.copy(),
        alerts=[alert],
        failures=[
            initialisation_failure,
            execution_failure,
        ],
        eligible_count=4,
    )

    original = deepcopy(result)

    stats = generate_detection_statistics(result)

    assert stats["execution"] == {
        "status": "PARTIAL",
        "eligible_records": 4,
    }

    assert stats["rules"] == {
        "supported": 4,
        "enabled": 4,
        "disabled": 0,
        "successful": 2,
        "failed": 2,
    }

    assert stats["alerts"] == {
        "total": 1,
        "by_severity": {
            "LOW": 1,
            "MEDIUM": 0,
            "HIGH": 0,
            "CRITICAL": 0,
        },
        "by_rule": {
            "UNUSUAL_DST_PORT": 1,
            "HIGH_CONNECTION_FREQUENCY": 0,
            "DESTINATION_DIVERSITY": 0,
            "KNOWN_MALICIOUS_IP": 0,
        },
    }

    assert stats["affected_records"] == {
        "count": 1,
        "percentage": 25.0,
    }

    assert result == original

    # Scenario 2: Mixed failures with no successful
    # enabled rules and two genuinely disabled rules.
    result = make_result(
        supported=supported.copy(),
        enabled={
            "HIGH_CONNECTION_FREQUENCY",
            "KNOWN_MALICIOUS_IP",
        },
        failures=[
            initialisation_failure,
            execution_failure,
        ],
        eligible_count=4,
    )

    original = deepcopy(result)

    stats = generate_detection_statistics(result)

    assert stats["execution"] == {
        "status": "FAILED",
        "eligible_records": 4,
    }

    assert stats["rules"] == {
        "supported": 4,
        "enabled": 2,
        "disabled": 2,
        "successful": 0,
        "failed": 2,
    }

    assert stats["alerts"] == {
        "total": 0,
        "by_severity": {
            "LOW": 0,
            "MEDIUM": 0,
            "HIGH": 0,
            "CRITICAL": 0,
        },
        "by_rule": {
            "HIGH_CONNECTION_FREQUENCY": 0,
            "KNOWN_MALICIOUS_IP": 0,
        },
    }

    assert stats["affected_records"] == {
        "count": 0,
        "percentage": 0.0,
    }

    assert result == original

if __name__ == "__main__":
    run_tests(globals())