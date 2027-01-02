from itertools import combinations
from models import CorrelatedFinding, FindingOrganisationResult

class FindingOrganiser:
    def _build_finding_lookup(self, findings: list[CorrelatedFinding]) -> dict[str, CorrelatedFinding]:
        if type(findings) != list:
            raise TypeError("Input findings are not stored in a list")
        finding_lookup = dict()
        for finding in findings:
            if not isinstance(finding, CorrelatedFinding):
                raise TypeError("Input finding is not a valid CorrelatedFinding object")
            if type(finding.finding_id) != str:
                raise TypeError("Input finding's finding ID is not a valid string")
            if finding.finding_id.strip() == "":
                raise ValueError("Input finding's finding ID is empty or whitespace-only")
            if finding.finding_id in finding_lookup:
                raise ValueError("Duplicate finding ID detected")
            finding_lookup[finding.finding_id] = finding
        return finding_lookup

    def _build_membership_lookup(self, finding_lookup: dict[str, CorrelatedFinding]) -> dict[str, frozenset[str]]:
        membership_lookup = dict()
        for finding_id, finding in finding_lookup.items():
            if not finding.is_correlated:
                continue
            membership_lookup[finding_id] = frozenset(finding.alert_ids)
        return membership_lookup

    def _identify_containment(self, membership_lookup: dict[str, frozenset[str]]) -> dict[str, set[str]]:
        containment_lookup = {finding_id: set() for finding_id in membership_lookup}
        for a, b in combinations(membership_lookup, 2):
            set_a, set_b = membership_lookup[a], membership_lookup[b]
            if len(set_a) == len(set_b):
                continue
            if set_a > set_b:
                containment_lookup[a].add(b)
            elif set_b > set_a:
                containment_lookup[b].add(a)
        return containment_lookup

    def _reduce_relationships(self, containment_lookup: dict[str, set[str]]) -> None:
        for finding_id, children in sorted(containment_lookup.items(), key=lambda item: len(item[1]), reverse=True):
            redundant_ids = set()
            for child in children:
                redundant_ids.update(containment_lookup[child])
            containment_lookup[finding_id] -= redundant_ids

    def organise(self, findings: list[CorrelatedFinding]) -> FindingOrganisationResult:
        finding_lookup = self._build_finding_lookup(findings)
        membership_lookup = self._build_membership_lookup(finding_lookup)
        containment_lookup = self._identify_containment(membership_lookup)
        self._reduce_relationships(containment_lookup)
        child_mapping = dict()
        for finding_id in finding_lookup:
            if finding_id not in containment_lookup:
                child_mapping[finding_id] = frozenset()
            else:
                child_mapping[finding_id] = frozenset(containment_lookup[finding_id])
        return FindingOrganisationResult(findings=finding_lookup, children=child_mapping)