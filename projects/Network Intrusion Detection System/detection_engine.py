from models import RuleFailure, Alert, Record
from rules.base import DetectionRule

class DetectionEngine:
    def __init__(self, rules: list[DetectionRule]) -> None:
        if type(rules) != list:
            raise TypeError("Input parameter is not a list")
        if len(rules) == 0:
            raise ValueError("Input list is empty")
        rule_ids = set()
        for rule in rules:
            if not isinstance(rule, DetectionRule):
                raise TypeError("Rule is not a valid DetectionRule object")
            if type(rule.rule_name) != str:
                raise TypeError("Rule name is not a string")
            if rule.rule_name.strip() == "":
                raise ValueError("Rule name is an empty string")
            if type(rule.rule_id) != str:
                raise TypeError("Rule ID is not a string")
            if rule.rule_id.strip() == "":
                raise ValueError("Rule ID is an empty string")
            if rule.rule_id in rule_ids:
                raise ValueError("Duplicate Rule IDs detected")
            rule_ids.add(rule.rule_id)
        self._rules = rules.copy()
        self._alert_id_counter = 1

    def _generate_alert_id(self) -> str:
        alert_id = f"ALERT-{self._alert_id_counter:04d}"
        self._alert_id_counter += 1
        return alert_id

    def detect(self, records: list[Record]) -> tuple[list[Alert], list[RuleFailure]]:
        alerts = []
        failures = []
        for rule in self._rules:
            try:
                rule_alerts = rule.detect(records)
            except Exception as e:
                failures.append(RuleFailure(rule.rule_id, type(e).__name__, str(e)))
            else:
                for alert in rule_alerts:
                    alert_id = self._generate_alert_id()
                    alert.alert_id = alert_id
                alerts.extend(rule_alerts)
        return (alerts, failures)