from models import BehaviouralExecutionResult, BehaviouralAlertExecutionResult, BehaviouralDetectionFailure, BehaviouralAlert
from behavioural_initialiser import BehaviouralInitialisationResult

def execute_behavioural_alert_generation(execution_result: BehaviouralExecutionResult, initialisation_result: BehaviouralInitialisationResult) -> BehaviouralAlertExecutionResult:
    if execution_result.status == "DISABLED":
        return BehaviouralAlertExecutionResult(status="DISABLED", alerts=tuple(), failure=None)
    if execution_result.status == "FAILED":
        return BehaviouralAlertExecutionResult(status="SKIPPED", alerts=tuple(), failure=None)
    alert_generator = initialisation_result.alert_generator
    alerts: list[BehaviouralAlert] = []
    try:
        for i, evidence in enumerate(execution_result.anomaly_evidence, start=1):
            alert = alert_generator.generate_alert(evidence)
            alert_id = f"BEH-{i:04d}"
            alert.alert_id = alert_id
            alerts.append(alert)
    except Exception as e:
        failure = BehaviouralDetectionFailure(exception_type=type(e).__name__, message=str(e), stage="ALERT_GENERATION")
        if len(alerts) > 0:
            status = "PARTIAL"
        else:
            status = "FAILED"
        return BehaviouralAlertExecutionResult(status=status, alerts=tuple(alerts), failure=failure)
    return BehaviouralAlertExecutionResult(status="COMPLETED", alerts=tuple(alerts), failure=None)