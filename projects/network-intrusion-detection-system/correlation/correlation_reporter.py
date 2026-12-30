from models import CorrelatedFinding
from correlation.correlation_execution_models import CorrelationExecutionResult, FindingAssessmentExecutionResult, CorrelationInitialisationResult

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

def generate_correlation_statistics(correlation_result: CorrelationExecutionResult, assessment_result: FindingAssessmentExecutionResult) -> dict:
    return {
        "execution": {
            "correlation_status": correlation_result.status,
            "assessment_status": assessment_result.status
        },
        "alerts": _generate_alert_statistics(correlation_result),
        "findings": _generate_finding_statistics(correlation_result),
        "assessment": _generate_assessment_statistics(correlation_result, assessment_result),
        "priority": _generate_priority_statistics(correlation_result, assessment_result)
    }

def _sort_findings_for_presentation(correlation_result: CorrelationExecutionResult, assessment_result: FindingAssessmentExecutionResult) -> list[CorrelatedFinding]:
    assessed_count = assessment_result.assessed_finding_count
    assessed_findings = correlation_result.findings[:assessed_count]
    assessed_sorted = sorted(assessed_findings, key=lambda finding: finding.priority_score, reverse=True)
    unassessed_findings = list(correlation_result.findings[assessed_count:])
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

def format_correlation_report(stats: dict, initialisation_result: CorrelationInitialisationResult, correlation_result: CorrelationExecutionResult, assessment_result: FindingAssessmentExecutionResult, show_finding_details: bool) -> str:
    lines = []
    lines.append("========================================")
    lines.append("         CORRELATION REPORT")
    lines.append("========================================")
    lines.append("")
    lines.append("EXECUTION STATUS")
    lines.append(f"Correlation: {stats['execution']['correlation_status']}")
    lines.append(f"Assessment: {stats['execution']['assessment_status']}")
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
    lines.append("INDIVIDUAL FINDINGS")
    if not show_finding_details:
        lines.append("Finding details disabled")
    elif stats['findings']['total_findings'] == 0:
        lines.append("No findings generated")
    else:
        findings_sorted = _sort_findings_for_presentation(correlation_result, assessment_result)
        for count, finding in enumerate(findings_sorted, start=1):
            lines.append("")
            lines.extend(_format_individual_finding(finding=finding, is_assessed=(count <= assessment_result.assessed_finding_count)))
    lines.append("")
    lines.append("CORRELATION FAILURES")
    combined_failures = list(initialisation_result.failures) + [correlation_result.failure] + [assessment_result.failure]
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