from collections import defaultdict
from models import Alert, CorrelatedFinding

class CorrelationEngine:
    def _build_alert_lookup(self, alerts: list[Alert]) -> dict[str, Alert]:
        if type(alerts) != list:
            raise TypeError("Input alerts are not stored in a list")
        alert_lookup = dict()
        for alert in alerts:
            if not isinstance(alert, Alert):
                raise TypeError("Input alert is not a valid Alert object")
            if type(alert.alert_id) != str:
                raise TypeError("Input alert ID is not a valid string")
            if alert.alert_id.strip() == "":
                raise ValueError("Input alert ID is empty or whitespace-only")
            if alert.alert_id in alert_lookup:
                raise ValueError("Duplicate alert ID detected")
            if type(alert.record_ids) != list:
                raise TypeError("Input alert record IDs are not stored in a list")
            if not alert.record_ids:
                raise ValueError("Input alert has empty record IDs list")
            for record_id in alert.record_ids:
                if type(record_id) != str:
                    raise TypeError("Input record ID is not a valid string")
                if record_id.strip() == "":
                    raise ValueError("Input record ID is empty or whitespace-only")
            alert_lookup[alert.alert_id] = alert
        return alert_lookup

    def _build_inverted_index(self, alert_lookup: dict[str, Alert]) -> dict[str, set[str]]:
        inverted_index = defaultdict(set)
        for alert_id, alert in alert_lookup.items():
            for record_id in alert.record_ids:
                inverted_index[record_id].add(alert_id)
        return dict(inverted_index)

    def _consolidate_memberships(self, inverted_index: dict[str, set[str]]) -> dict[frozenset[str], set[str]]:
        memberships = defaultdict(set)
        for record_id, alert_ids in inverted_index.items():
            if len(alert_ids) < 2:
                continue
            memberships[frozenset(alert_ids)].add(record_id)
        return dict(memberships)

    def _get_participating_alert_ids(self, memberships: dict[frozenset[str], set[str]]) -> set[str]:
        participating_alert_ids = set()
        for alert_ids in memberships:
            participating_alert_ids.update(alert_ids)
        return participating_alert_ids

    def _construct_finding(self, finding_id: str, alert_ids: frozenset[str], grouping_record_ids: frozenset[str], alert_lookup: dict[str, Alert]) -> CorrelatedFinding:
        alert_ids_sorted = sorted(alert_ids)
        alerts = tuple(alert_lookup[alert_id] for alert_id in alert_ids_sorted)
        contributing_record_ids = set()
        for alert in alerts:
            contributing_record_ids.update(alert.record_ids)
        return CorrelatedFinding(finding_id=finding_id, alerts=alerts, grouping_record_ids=grouping_record_ids, contributing_record_ids=frozenset(contributing_record_ids))

    def correlate(self, alerts: list[Alert]) -> list[CorrelatedFinding]:
        alert_lookup = self._build_alert_lookup(alerts)
        inverted_index = self._build_inverted_index(alert_lookup)
        memberships = self._consolidate_memberships(inverted_index)
        participating_alert_ids = self._get_participating_alert_ids(memberships)
        independent_alert_ids = alert_lookup.keys() - participating_alert_ids
        findings = []
        counter = 1
        for alert_ids in sorted(memberships.keys(), key=lambda membership: tuple(sorted(membership))):
            findings.append(self._construct_finding(finding_id=f"FIND-{counter:04d}", alert_ids=alert_ids, grouping_record_ids=frozenset(memberships[alert_ids]), alert_lookup=alert_lookup))
            counter += 1
        for alert_id in sorted(independent_alert_ids):
            findings.append(self._construct_finding(finding_id=f"FIND-{counter:04d}", alert_ids=frozenset({alert_id}), grouping_record_ids=frozenset(), alert_lookup=alert_lookup))
            counter += 1
        return findings
        