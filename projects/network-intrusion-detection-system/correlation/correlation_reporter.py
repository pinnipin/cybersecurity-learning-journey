from collections import Counter
from models import CorrelatedFinding
from correlation.correlation_execution_models import CorrelationExecutionResult, FindingAssessmentExecutionResult, CorrelationInitialisationResult, FindingOrganisationExecutionResult, FindingOrganisationResult

def _calculate_percentage(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return numerator / denominator * 100

def _generate_alert_statistics(correlation_result: CorrelationExecutionResult) -> dict:
    input_alerts = correlation_result.input_alert_count
    represented_alerts = set()
    correlated_alerts = set()
    total_alert_references = 0
    for finding in correlation_result.findings:
        total_alert_references += finding.alert_count
        alert_ids = finding.alert_ids
        represented_alerts.update(alert_ids)
        if finding.is_correlated:
            correlated_alerts.update(alert_ids)
    represented_alert_count = len(represented_alerts)
    unrepresented_alerts = input_alerts - represented_alert_count
    coverage_percentage = _calculate_percentage(represented_alert_count, input_alerts)
    correlated_alert_count = len(correlated_alerts)
    independent_alerts = represented_alert_count - correlated_alert_count
    correlation_percentage = _calculate_percentage(correlated_alert_count, input_alerts)
    return {
    "input_alerts": input_alerts,
    "represented_alerts": represented_alert_count,
    "unrepresented_alerts": unrepresented_alerts,
    "coverage_percentage": coverage_percentage,
    "correlated_alerts": correlated_alert_count,
    "independent_alerts": independent_alerts,
    "correlation_percentage": correlation_percentage,
    "total_alert_references": total_alert_references
}

def _generate_finding_statistics(correlation_result: CorrelationExecutionResult) -> dict:
    total_findings = len(correlation_result.findings)
    correlated_findings = 0
    grouping_records = set()
    contributing_records = set()
    for finding in correlation_result.findings:
        if finding.is_correlated:
            correlated_findings += 1
            grouping_records.update(finding.grouping_record_ids)
        contributing_records.update(finding.contributing_record_ids)
    return {
        "total_findings": total_findings,
        "correlated_findings": correlated_findings,
        "independent_findings": total_findings - correlated_findings,
        "unique_grouping_records": len(grouping_records),
        "unique_contributing_records": len(contributing_records)
    }

def _generate_assessment_statistics(correlation_result: CorrelationExecutionResult, assessment_result: FindingAssessmentExecutionResult) -> dict:
    eligible_findings = assessment_result.eligible_finding_count
    assessed_findings = assessment_result.assessed_finding_count
    unassessed_findings = assessment_result.unassessed_finding_count
    assessment_percentage = _calculate_percentage(assessed_findings, eligible_findings)
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for finding in correlation_result.findings[:assessed_findings]:
        by_severity[finding.severity] += 1
    return {
        "eligible_findings": eligible_findings,
        "assessed_findings": assessed_findings,
        "unassessed_findings": unassessed_findings,
        "assessment_percentage": assessment_percentage,
        "by_severity": by_severity
    }

def _generate_priority_statistics(correlation_result: CorrelationExecutionResult, assessment_result: FindingAssessmentExecutionResult) -> dict:
    assessed_count = assessment_result.assessed_finding_count
    if assessed_count == 0:
        return {"minimum": None, "maximum": None, "mean": None}
    priority_scores = []
    for finding in correlation_result.findings[:assessed_count]:
        priority_scores.append(finding.priority_score)
    minimum = min(priority_scores)
    maximum = max(priority_scores)
    mean = sum(priority_scores) / assessed_count
    return {"minimum": minimum, "maximum": maximum, "mean": mean}

def _generate_organisation_statistics(organisation_execution_result: FindingOrganisationExecutionResult) -> dict:
    if organisation_execution_result.status in {"DISABLED", "SKIPPED", "FAILED"}:
        return {"root_findings": None, "non_root_findings": None, "immediate_relationships": None, "multi_parent_findings": None}
    organisation_result = organisation_execution_result.organisation_result
    root_findings = len(organisation_result.root_finding_ids)
    non_root_findings = len(organisation_result.findings) - root_findings
    immediate_relationships = sum(len(children) for children in organisation_result.children.values())
    parent_relationships = Counter()
    for children in organisation_result.children.values():
        for child in children:
            parent_relationships[child] += 1
    return {
        "root_findings": root_findings, 
        "non_root_findings": non_root_findings, 
        "immediate_relationships": immediate_relationships, 
        "multi_parent_findings": sum(1 for count in parent_relationships.values() if count > 1)
        }

def generate_correlation_statistics(correlation_result: CorrelationExecutionResult, assessment_result: FindingAssessmentExecutionResult, organisation_execution_result: FindingOrganisationExecutionResult) -> dict:
    return {
        "execution": {
            "correlation_status": correlation_result.status,
            "assessment_status": assessment_result.status,
            "organisation_status": organisation_execution_result.status
        },
        "alerts": _generate_alert_statistics(correlation_result),
        "findings": _generate_finding_statistics(correlation_result),
        "assessment": _generate_assessment_statistics(correlation_result, assessment_result),
        "priority": _generate_priority_statistics(correlation_result, assessment_result),
        "organisation": _generate_organisation_statistics(organisation_execution_result)
    }

def _sort_findings_for_presentation(findings: list[CorrelatedFinding], assessed_finding_ids: set[str]) -> list[CorrelatedFinding]:
    assessed_findings = [finding for finding in findings if finding.finding_id in assessed_finding_ids]
    assessed_sorted = sorted(assessed_findings, key=lambda finding: (-finding.priority_score, finding.finding_id))
    unassessed_findings = sorted([finding for finding in findings if finding.finding_id not in assessed_finding_ids], key=lambda finding: finding.finding_id)
    return assessed_sorted + unassessed_findings

def _format_individual_finding(finding: CorrelatedFinding, is_assessed: bool) -> list[str]:
    lines = []
    lines.append(f"Finding ID: {finding.finding_id}")
    lines.append(f"Type: {'CORRELATED' if finding.is_correlated else 'INDEPENDENT'}")
    lines.append(f"Severity: {finding.severity if is_assessed else 'UNASSESSED'}")
    lines.append(f"Investigation priority: {format(finding.priority_score, '.2f') if is_assessed else 'N/A'}")
    lines.append(f"First seen: {finding.first_seen.strftime('%Y-%m-%d %H:%M:%S')} UTC")
    lines.append(f"Member alerts: {finding.alert_count}")
    lines.append(f"Distinct rules: {len(finding.rule_ids)}")
    lines.append(f"Grouping records: {len(finding.grouping_record_ids)}")
    lines.append(f"Contributing records: {len(finding.contributing_record_ids)}")
    lines.append("")
    lines.append("Member alert details:")
    for alert in finding.alerts:
        lines.append(f"  {alert.alert_id} | {alert.severity} | {alert.rule_id}")
    lines.append("")
    lines.append("Grouping record IDs:")
    if len(finding.grouping_record_ids) == 0:
        lines.append("  None")
    else:
        for record_id in sorted(finding.grouping_record_ids):
            lines.append(f"  {record_id}")
    return lines

def _format_finding_subtree(
    finding_id: str,
    organisation_result: FindingOrganisationResult,
    assessed_finding_ids: set[str],
    displayed_finding_ids: set[str],
    depth: int
) -> list[str]:
    indentation = "    " * depth
    if finding_id in displayed_finding_ids:
        return [f"{indentation}{finding_id} (see earlier finding details)"]
    lines = []
    finding = organisation_result.findings[finding_id]
    lines.extend([indentation + line for line in _format_individual_finding(finding=finding, is_assessed=(finding.finding_id in assessed_finding_ids))])
    displayed_finding_ids.add(finding_id)
    children = [organisation_result.findings[fid] for fid in organisation_result.children[finding_id]]
    children = _sort_findings_for_presentation(children, assessed_finding_ids)
    for child in children:
        lines.append("")
        lines.extend(_format_finding_subtree(finding_id=child.finding_id, organisation_result=organisation_result, assessed_finding_ids=assessed_finding_ids, displayed_finding_ids=displayed_finding_ids, depth=depth+1))
    return lines
    
def _format_hierarchical_findings(organisation_result: FindingOrganisationResult, assessed_finding_ids: set[str]) -> list[str]:
    output = []
    displayed_finding_ids = set()
    roots = [organisation_result.findings[fid] for fid in organisation_result.root_finding_ids]
    roots = _sort_findings_for_presentation(roots, assessed_finding_ids)
    for root in roots:
        output.append("")
        output.extend(_format_finding_subtree(finding_id=root.finding_id, organisation_result=organisation_result, assessed_finding_ids=assessed_finding_ids, displayed_finding_ids=displayed_finding_ids, depth=0))
    return output

def format_correlation_report(stats: dict,
    initialisation_result: CorrelationInitialisationResult,
    correlation_result: CorrelationExecutionResult,
    assessment_result: FindingAssessmentExecutionResult,
    organisation_execution_result: FindingOrganisationExecutionResult,
    show_finding_details: bool) -> str:
    lines = []
    lines.append("========================================")
    lines.append("         CORRELATION REPORT")
    lines.append("========================================")
    lines.append("")
    lines.append("EXECUTION STATUS")
    lines.append(f"Correlation: {stats['execution']['correlation_status']}")
    lines.append(f"Assessment: {stats['execution']['assessment_status']}")
    lines.append(f"Organisation: {stats['execution']['organisation_status']}")
    lines.append("")
    lines.append("ALERT COVERAGE")
    lines.append(f"Input alerts: {stats['alerts']['input_alerts']}")
    lines.append(f"Represented alerts: {stats['alerts']['represented_alerts']}")
    lines.append(f"Unrepresented alerts: {stats['alerts']['unrepresented_alerts']}")
    if stats['alerts']['input_alerts'] > 0:
        lines.append(f"Alert coverage: {stats['alerts']['coverage_percentage']:.2f}%")
    else:
        lines.append("Alert coverage: N/A")
    lines.append("")
    lines.append("FINDING SUMMARY")
    lines.append(f"Total findings: {stats['findings']['total_findings']}")
    lines.append(f"Correlated findings: {stats['findings']['correlated_findings']}")
    lines.append(f"Independent findings: {stats['findings']['independent_findings']}")
    lines.append("")
    lines.append("ALERT PARTICIPATION")
    lines.append(f"Unique correlated alerts: {stats['alerts']['correlated_alerts']}")
    lines.append(f"Unique independent alerts: {stats['alerts']['independent_alerts']}")
    if stats['alerts']['input_alerts'] > 0:
        lines.append(f"Correlation participation: {stats['alerts']['correlation_percentage']:.2f}%")
    else:
        lines.append("Correlation participation: N/A")
    lines.append(f"Total alert references: {stats['alerts']['total_alert_references']}")
    lines.append("")
    lines.append("ASSESSMENT COVERAGE")
    lines.append(f"Eligible findings: {stats['assessment']['eligible_findings']}")
    lines.append(f"Assessed findings: {stats['assessment']['assessed_findings']}")
    lines.append(f"Unassessed findings: {stats['assessment']['unassessed_findings']}")
    if stats['assessment']['eligible_findings'] > 0:
        lines.append(f"Assessment coverage: {stats['assessment']['assessment_percentage']:.2f}%")
    else:
        lines.append("Assessment coverage: N/A")
    lines.append("")
    lines.append("SEVERITY DISTRIBUTION")
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        lines.append(f"  {severity}: {stats['assessment']['by_severity'][severity]}")
    lines.append("")
    lines.append("PRIORITY STATISTICS")
    lines.append(f"Minimum priority score: {format(stats['priority']['minimum'], '.2f') if stats['priority']['minimum'] is not None else 'N/A'}")
    lines.append(f"Maximum priority score: {format(stats['priority']['maximum'], '.2f') if stats['priority']['maximum'] is not None else 'N/A'}")
    lines.append(f"Mean priority score: {format(stats['priority']['mean'], '.2f') if stats['priority']['mean'] is not None else 'N/A'}")
    lines.append("")
    lines.append("EVIDENCE COVERAGE")
    lines.append(f"Unique grouping records: {stats['findings']['unique_grouping_records']}")
    lines.append(f"Unique contributing records: {stats['findings']['unique_contributing_records']}")
    lines.append("")
    lines.append("ORGANISATION SUMMARY")
    if stats['organisation']['root_findings'] is not None:
        lines.append(f"Root findings: {stats['organisation']['root_findings']}")
        lines.append(f"Non-root findings: {stats['organisation']['non_root_findings']}")
        lines.append(f"Immediate relationships: {stats['organisation']['immediate_relationships']}")
        lines.append(f"Multi-parent findings: {stats['organisation']['multi_parent_findings']}")
    else:
        lines.append("Root findings: N/A")
        lines.append("Non-root findings: N/A")
        lines.append("Immediate relationships: N/A")
        lines.append("Multi-parent findings: N/A")
    lines.append("")
    lines.append("INDIVIDUAL FINDINGS")
    if not show_finding_details:
        lines.append("Finding details disabled")
    elif stats['findings']['total_findings'] == 0:
        lines.append("No findings generated")
    else:
        assessed_finding_ids = {finding.finding_id for finding in correlation_result.findings[:assessment_result.assessed_finding_count]}
        if organisation_execution_result.status == "COMPLETED":
            lines.extend(_format_hierarchical_findings(organisation_result=organisation_execution_result.organisation_result, assessed_finding_ids=assessed_finding_ids))
        else:
            findings_sorted = _sort_findings_for_presentation(findings=list(correlation_result.findings), assessed_finding_ids=assessed_finding_ids)
            for finding in findings_sorted:
                lines.append("")
                lines.extend(_format_individual_finding(finding=finding, is_assessed=(finding.finding_id in assessed_finding_ids)))
    lines.append("")
    lines.append("CORRELATION FAILURES")
    combined_failures = list(initialisation_result.failures) + [correlation_result.failure] + [assessment_result.failure] + [organisation_execution_result.failure]
    filtered_failures = [failure for failure in combined_failures if failure is not None]
    if not filtered_failures:
        lines.append("No failures recorded")
    else:
        for failure in filtered_failures:
            lines.append("")
            lines.append(f"Stage: {failure.stage}")
            if failure.finding_id is not None:
                lines.append(f"Finding ID: {failure.finding_id}")
            lines.append(f"Exception type: {failure.exception_type}")
            lines.append(f"Message: {failure.message}")
    lines.append("")
    lines.append("========================================")
    return "\n".join(lines)