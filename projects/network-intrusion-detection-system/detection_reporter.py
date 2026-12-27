from models import DetectionResult

def generate_detection_statistics(result: DetectionResult) -> dict:
    supported = len(result.supported_rule_ids)
    enabled = len(result.enabled_rule_ids)
    failed = set()
    for failure in result.failures:
        failed.add(failure.rule_id)
    alerts = {"total": 0, "by_severity": dict(), "by_rule": dict()}
    affected_ids = set()
    if not result.enabled_rule_ids:
        status = "DISABLED"
    elif all(rule_id in failed for rule_id in result.enabled_rule_ids):
        status = "FAILED"
    elif any(rule_id in failed for rule_id in result.enabled_rule_ids):
        status = "PARTIAL"
    else:
        status = "COMPLETED"
    for alert in result.alerts:
        alerts["total"] += 1
        affected_ids.update(alert.record_ids)
        if alert.severity not in alerts["by_severity"]:
            alerts["by_severity"][alert.severity] = 1
        else:
            alerts["by_severity"][alert.severity] += 1
        if alert.rule_id not in alerts["by_rule"]:
            alerts["by_rule"][alert.rule_id] = 1
        else:
            alerts["by_rule"][alert.rule_id] += 1
    for rule in result.enabled_rule_ids:
        if rule not in alerts["by_rule"]:
            alerts["by_rule"][rule] = 0
    for severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        if severity not in alerts["by_severity"]:
            alerts["by_severity"][severity] = 0
    count = len(affected_ids)
    if result.eligible_record_count > 0:
        percentage = count / result.eligible_record_count * 100
    else:
        percentage = 0.0
    stats = {
        "execution": {
            "status": status,
            "eligible_records": result.eligible_record_count
        },
        "rules": {
            "supported": supported,
            "enabled": enabled,
            "disabled": supported - enabled,
            "successful": enabled - len(failed),
            "failed": len(failed)
        },
        "alerts": alerts,
        "affected_records": {
            "count": count,
            "percentage": percentage
        }
    }
    return stats

def format_detection_report(statistics: dict, result: DetectionResult, show_alert_details: bool = False) -> str:
    output = "========================================\n  NIDS V1.0 DETECTION REPORT\n========================================\n\n"
    output += "DETECTION EXECUTION\n"
    status = statistics['execution']['status']
    output += f"{'Execution status:':<25}{status:>6}\n"
    output += f"{'Eligible records:':<25}{statistics['execution']['eligible_records']:>6}\n"
    if status == "COMPLETED":
        output += "All enabled rules executed successfully\n\n"
    elif status == "PARTIAL":
        output += "Some enabled rules failed\n\n"
    elif status == "FAILED":
        output += "All enabled rules failed\n\n"
    else:
        output += "Detection disabled by configuration\n\n"
    if statistics['execution']['eligible_records'] == 0:
        output += "No eligible records were available for detection\n\n"
    output += "RULE COVERAGE\n"
    output += f"{'Supported rules:':<25}{statistics['rules']['supported']:>6}\n"
    output += f"{'Enabled rules:':<25}{statistics['rules']['enabled']:>6}\n"
    output += f"{'Disabled rules:':<25}{statistics['rules']['disabled']:>6}\n"
    output += f"{'Successful rules:':<25}{statistics['rules']['successful']:>6}\n"
    output += f"{'Failed rules:':<25}{statistics['rules']['failed']:>6}\n\n"
    output += "ALERT SUMMARY\n"
    output += f"{'Total alerts:':<25}{statistics['alerts']['total']:>6}\n"
    output += f"{'CRITICAL:':<25}{statistics['alerts']['by_severity']['CRITICAL']:>6}\n"
    output += f"{'HIGH:':<25}{statistics['alerts']['by_severity']['HIGH']:>6}\n"
    output += f"{'MEDIUM:':<25}{statistics['alerts']['by_severity']['MEDIUM']:>6}\n"
    output += f"{'LOW:':<25}{statistics['alerts']['by_severity']['LOW']:>6}\n\n"
    output += "ALERTS BY RULE\n"
    if statistics['rules']['enabled'] > 0:
        for rule_id in sorted(statistics['alerts']['by_rule'].keys()):
            output += f"{rule_id:<25}{statistics['alerts']['by_rule'][rule_id]:>6}\n"
    else:
        output += "No enabled rules\n"
    output += "\nAFFECTED RECORDS\n"
    output += f"{'Unique affected records:':<25}{statistics['affected_records']['count']:>6}/{statistics['execution']['eligible_records']}\n"
    output += f"{'Affected percentage:':<25}{statistics['affected_records']['percentage']:>6.2f}%\n\n"
    output += "INDIVIDUAL ALERTS\n"
    if show_alert_details:
        if statistics['alerts']['total'] == 0:
            output += "No alerts generated\n\n"
        else:
            for alert in result.alerts:
                output += f"{'Alert ID:':<25}{alert.alert_id:>6}\n"
                output += f"{'Rule ID:':<25}{alert.rule_id:>6}\n"
                output += "Record IDs:\n"
                for record_id in alert.record_ids:
                    output += f"{record_id}\n"
                output += f"{'Severity:':<25}{alert.severity:>6}\n"
                output += f"{'First seen:':<25}{alert.first_seen.strftime('%Y-%m-%d %H:%M:%S'):>6} UTC\n"
                output += f"{'Message:':<25}{alert.message:>6}\n\n"
    else:
        output += "Individual alert details are disabled\n\n"
    output += "RULE FAILURES\n"
    if statistics['rules']['failed'] > 0:
        for failure in result.failures:
            output += f"{'Rule ID:':<25}{failure.rule_id:>6}\n"
            output += f"{'Stage:':<25}{failure.stage:>6}\n"
            output += f"{'Exception type:':<25}{failure.exception_type:>6}\n"
            output += f"{'Message:':<25}{failure.message:>6}\n\n"
    else:
        output += "No rule failures\n\n"
    output += "========================================"
    return output