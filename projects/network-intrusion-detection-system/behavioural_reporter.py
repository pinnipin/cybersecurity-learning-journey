from copy import deepcopy
from models import BehaviouralExecutionResult, BehaviouralAlertExecutionResult

def _calculate_percentage(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return numerator / denominator * 100

def generate_behavioural_statistics(execution_result: BehaviouralExecutionResult, alert_execution_result: BehaviouralAlertExecutionResult) -> dict:
    detection_status = execution_result.status
    alert_generation_status = alert_execution_result.status
    eligible_records = execution_result.eligible_record_count
    processed_observations = execution_result.processed_observation_count
    unprocessed_records = eligible_records - processed_observations
    processing_percentage = _calculate_percentage(processed_observations, eligible_records)
    readiness_states = dict()
    accepted = rejected = unprotected_learning = 0
    rejection_reasons = {"ANOMALY_DETECTED": 0, "IOC_MATCH": 0, "IOC_FAILED": 0, "IOC_DISABLED": 0}
    evaluated = unevaluated = normal = anomalous = 0
    for observation_result in execution_result.observation_results:
        readiness_states[observation_result.src_ip] = observation_result.readiness_after
        if observation_result.learning_accepted:
            accepted += 1
            if observation_result.ioc_context.execution_status != "SUCCESSFUL":
                unprotected_learning += 1
        else:
            rejected += 1
            for reason in observation_result.rejection_reasons:
                rejection_reasons[reason] += 1
        if observation_result.anomaly_evaluation is None:
            unevaluated += 1
        else:
            evaluated += 1
            if observation_result.anomaly_evaluation.is_anomalous:
                anomalous += 1
            else:
                normal += 1
    anomaly_percentage = _calculate_percentage(anomalous, evaluated)
    uninitialised = learning = ready = 0
    for readiness in readiness_states.values():
        if readiness == "UNINITIALISED":
            uninitialised += 1
        elif readiness == "LEARNING":
            learning += 1
        else:
            ready += 1
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    record_ids = set()
    for alert in alert_execution_result.alerts:
        by_severity[alert.severity] += 1
        record_ids.update(alert.record_ids)
    affected_record_percentage = _calculate_percentage(len(record_ids), eligible_records)
    stats = {
        "execution": {
            "detection_status": detection_status,
            "alert_generation_status": alert_generation_status
        },
        "observation_coverage": {
            "eligible_records": eligible_records,
            "processed_observations": processed_observations,
            "unprocessed_records": unprocessed_records,
            "processing_percentage": processing_percentage
        },
        "baseline_readiness": {
            "observed_sources": len(readiness_states),
            "uninitialised": uninitialised,
            "learning": learning,
            "ready": ready
        },
        "baseline_learning": {
            "accepted": accepted,
            "rejected": rejected,
            "unprotected_learning": unprotected_learning,
            "rejection_reasons": rejection_reasons
        },
        "anomaly_evaluation": {
            "evaluated": evaluated,
            "unevaluated": unevaluated,
            "normal": normal,
            "anomalous": anomalous,
            "anomaly_percentage": anomaly_percentage
        },
        "alerts": {
            "total": len(alert_execution_result.alerts),
            "by_severity": by_severity
        },
        "affected_records": {
            "unique_count": len(record_ids),
            "percentage": affected_record_percentage
        },
        "metric_diagnostics": generate_metric_diagnostics(execution_result)
    }
    return stats

def format_behavioural_report(stats: dict, execution_result: BehaviouralExecutionResult, alert_execution_result: BehaviouralAlertExecutionResult, show_alert_details: bool) -> str:
    lines = []
    lines.append("========================================")
    lines.append("     BEHAVIOURAL DETECTION REPORT")
    lines.append("========================================")
    lines.append("")
    lines.append("EXECUTION STATUS")
    execution = stats['execution']
    lines.append(f"Detection: {execution['detection_status']}")
    lines.append(f"Alert generation: {execution['alert_generation_status']}")
    lines.append("")
    lines.append("OBSERVATION COVERAGE")
    observation_coverage = stats['observation_coverage']
    lines.append(f"Eligible records: {observation_coverage['eligible_records']}")
    lines.append(f"Processed observations: {observation_coverage['processed_observations']}")
    lines.append(f"Unprocessed records: {observation_coverage['unprocessed_records']}")
    if observation_coverage['eligible_records'] == 0:
        lines.append("Processing coverage: N/A")
    else:
        lines.append(f"Processing coverage: {observation_coverage['processing_percentage']:.2f}%")
    lines.append("")
    lines.append("BASELINE READINESS")
    baseline_readiness = stats["baseline_readiness"]
    lines.append(f"Observed sources: {baseline_readiness['observed_sources']}")
    lines.append(f"Uninitialised: {baseline_readiness['uninitialised']}")
    lines.append(f"Learning: {baseline_readiness['learning']}")
    lines.append(f"Ready: {baseline_readiness['ready']}")
    lines.append("")
    lines.append("BASELINE LEARNING")
    baseline_learning = stats["baseline_learning"]
    lines.append(f"Accepted observations: {baseline_learning['accepted']}")
    lines.append(f"Rejected observations: {baseline_learning['rejected']}")
    lines.append(f"Unprotected learning: {baseline_learning['unprotected_learning']}")
    lines.append("")
    lines.append("Rejection reasons:")
    for reason, count in baseline_learning['rejection_reasons'].items():
        lines.append(f"  {reason}: {count}")
    lines.append("")
    lines.append("ANOMALY EVALUATION")
    anomaly_evaluation = stats["anomaly_evaluation"]
    lines.append(f"Evaluated observations: {anomaly_evaluation['evaluated']}")
    lines.append(f"Unevaluated observations: {anomaly_evaluation['unevaluated']}")
    lines.append(f"Normal observations: {anomaly_evaluation['normal']}")
    lines.append(f"Anomalous observations: {anomaly_evaluation['anomalous']}")
    if anomaly_evaluation['evaluated'] == 0:
        lines.append("Anomaly percentage: N/A")
    else:
        lines.append(f"Anomaly percentage: {anomaly_evaluation['anomaly_percentage']:.2f}%")
    lines.append("")
    lines.append("METRIC DIAGNOSTICS")
    lines.append("")
    for metric, diagnostic in stats['metric_diagnostics'].items():
        lines.append("")
        lines.append(metric)
        lines.append(f"  Total evaluations: {diagnostic['total']}")
        lines.append(f"  Normal evaluations: {diagnostic['normal']}")
        lines.append(f"  Anomalous evaluations: {diagnostic['anomalous']}")
        if diagnostic['total'] == 0:
            lines.append("  Anomaly percentage: N/A")
        else:
            lines.append(f"  Anomaly percentage: {diagnostic['anomaly_percentage']:.2f}%")
        lines.append("")
        lines.append(f"{'Method':<24}{'Evaluated':>10}{'Normal':>10}{'Anomalous':>10}")
        for method, method_stats in diagnostic['evals_by_method'].items():
            lines.append(f"{method:<24}{method_stats['evaluated']:>10}{method_stats['normal']:>10}{method_stats['anomalous']:>10}")
    lines.append("")
    lines.append("ALERT SUMMARY")
    alerts = stats["alerts"]
    lines.append(f"Total alerts: {alerts['total']}")
    for severity, count in alerts['by_severity'].items():
        lines.append(f"  {severity}: {count}")
    lines.append("")
    lines.append("AFFECTED RECORDS")
    affected_records = stats["affected_records"]
    lines.append(f"Unique contributing records: {affected_records['unique_count']}")
    if observation_coverage['eligible_records'] == 0:
        lines.append("Affected record percentage: N/A")
    else:
        lines.append(f"Affected record percentage: {affected_records['percentage']:.2f}%")
    lines.append("")
    lines.append("INDIVIDUAL ALERTS")
    if not show_alert_details:
        lines.append("Alert details disabled")
        lines.append("")
    elif alerts['total'] == 0:
        lines.append("No behavioural alerts generated")
        lines.append("")
    else:
        lines.append("")
        for alert in alert_execution_result.alerts:
            lines.append(f"Alert ID: {alert.alert_id}")
            lines.append(f"Rule ID: {alert.rule_id}")
            lines.append(f"Severity: {alert.severity}")
            lines.append(f"First seen: {alert.first_seen.strftime('%Y-%m-%d %H:%M:%S')} UTC")
            lines.append(f"Evaluation time: {alert.anomaly_evaluation.timestamp.strftime('%Y-%m-%d %H:%M:%S')} UTC")
            lines.append(f"Contributing records: {len(alert.record_ids)}")
            lines.append(f"Message: {alert.message}")
            lines.append("")
    lines.append("BEHAVIOURAL DETECTION FAILURES")
    detection_failure = execution_result.failure
    alert_generation_failure = alert_execution_result.failure
    if detection_failure is None and alert_generation_failure is None:
        lines.append("No failures recorded")
    else:
        for failure in (detection_failure, alert_generation_failure):
            if failure is not None:
                lines.append("")
                lines.append(f"Stage: {failure.stage}")
                lines.append(f"Exception type: {failure.exception_type}")
                lines.append(f"Message: {failure.message}")
    lines.append("")
    lines.append("========================================")
    return "\n".join(lines)


def generate_metric_diagnostics(execution_result: BehaviouralExecutionResult) -> dict:
    metric_names = (
        "connection_count",
        "destination_count",
        "bytes_sent",
        "bytes_received",
        "packet_count"
    )
    deviation_methods = (
        "Z_SCORE",
        "RELATIVE_DEVIATION",
        "ABSOLUTE_DEVIATION"
    )
    metric_stats_template = {
        "total": 0,
        "normal": 0,
        "anomalous": 0,
        "anomaly_percentage": 0.0,
        "evals_by_method": {method: {
            "evaluated": 0,
            "normal": 0,
            "anomalous": 0
        } for method in deviation_methods}
    }
    stats = {metric: deepcopy(metric_stats_template) for metric in metric_names}
    for observation_result in execution_result.observation_results:
        if observation_result.anomaly_evaluation is None:
            continue
        for metric_result in observation_result.anomaly_evaluation.metric_results:
            metric_stats = stats[metric_result.metric_name]
            metric_stats['total'] += 1
            metric_stats['evals_by_method'][metric_result.method]['evaluated'] += 1
            if metric_result.is_anomalous:
                metric_stats['anomalous'] += 1
                metric_stats['evals_by_method'][metric_result.method]['anomalous'] += 1
            else:
                metric_stats['normal'] += 1
                metric_stats['evals_by_method'][metric_result.method]['normal'] += 1
    for metric in stats.values():
        metric['anomaly_percentage'] = _calculate_percentage(metric['anomalous'], metric['total'])
    return stats