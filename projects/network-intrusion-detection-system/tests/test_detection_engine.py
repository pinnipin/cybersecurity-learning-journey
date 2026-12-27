from models import Record, Alert, RuleFailure
from rules.base import DetectionRule
from detection_engine import DetectionEngine
from tests.fixtures import make_record
from tests.runner import run_tests
from tests.exception_assertions import assert_raises as expect_exception


class MockRule(DetectionRule):
    def __init__(
        self,
        rule_id="MOCK_RULE",
        rule_name="Mock Detection Rule",
        alert_count=1,
        initial_alert_id=None
    ):
        self._rule_id = rule_id
        self._rule_name = rule_name
        self._alert_count = alert_count
        self._initial_alert_id = initial_alert_id

    @property
    def rule_id(self):
        return self._rule_id

    @property
    def rule_name(self):
        return self._rule_name

    def detect(self, records: list[Record]) -> list[Alert]:
        return [
            Alert(
                alert_id=self._initial_alert_id,
                rule_id=self.rule_id,
                record_ids=[records[0].record_id],
                severity="LOW",
                first_seen=records[0].connection.timestamp,
                message="Mock detection"
            )
            for _ in range(self._alert_count)
        ]


class FailingRule(DetectionRule):
    rule_id = "FAILING_RULE"
    rule_name = "Failing Detection Rule"

    def detect(self, records: list[Record]) -> list[Alert]:
        raise RuntimeError("Simulated rule failure")


def make_test_records() -> list[Record]:
    return [
        make_record("TEST:1"),
        make_record("TEST:2"),
        make_record("TEST:3")
    ]

def test_constructor():
    engine = DetectionEngine([MockRule()])

    expect_exception(
        TypeError,
        DetectionEngine,
        None
    )

    expect_exception(
        ValueError,
        DetectionEngine,
        []
    )

    expect_exception(
        ValueError,
        DetectionEngine,
        [
            MockRule(rule_id="DUPLICATE"),
            MockRule(rule_id="DUPLICATE")
        ]
    )

def test_multiple_rules():
    engine = DetectionEngine([
        MockRule(rule_id="RULE_A", alert_count=2),
        MockRule(rule_id="RULE_B", alert_count=1)
    ])

    alerts, failures = engine.detect(
        make_test_records()
    )

    assert len(alerts) == 3
    assert len(failures) == 0

    assert all(
        isinstance(alert, Alert)
        for alert in alerts
    )

    assert [alert.alert_id for alert in alerts] == [
        "ALERT-0001",
        "ALERT-0002",
        "ALERT-0003"
    ]

    assert [alert.rule_id for alert in alerts] == [
        "RULE_A",
        "RULE_A",
        "RULE_B"
    ]

def test_failure_isolation():
    engine = DetectionEngine([
        MockRule(rule_id="RULE_A"),
        FailingRule(),
        MockRule(rule_id="RULE_B")
    ])

    alerts, failures = engine.detect(
        make_test_records()
    )

    assert len(alerts) == 2
    assert len(failures) == 1

    assert alerts[0].rule_id == "RULE_A"
    assert alerts[1].rule_id == "RULE_B"

    failure = failures[0]

    assert isinstance(failure, RuleFailure)
    assert failure.rule_id == "FAILING_RULE"
    assert failure.exception_type == "RuntimeError"
    assert failure.message == "Simulated rule failure"

    assert alerts[0].alert_id == "ALERT-0001"
    assert alerts[1].alert_id == "ALERT-0002"

def test_repeated_execution():
    engine = DetectionEngine([MockRule()])

    records = make_test_records()

    first_alerts, first_failures = engine.detect(records)
    second_alerts, second_failures = engine.detect(records)

    assert len(first_alerts) == 1
    assert len(second_alerts) == 1

    assert first_alerts[0].alert_id == "ALERT-0001"
    assert second_alerts[0].alert_id == "ALERT-0002"

    assert first_alerts is not second_alerts
    assert first_failures is not second_failures

if __name__ == "__main__":
    run_tests(globals())