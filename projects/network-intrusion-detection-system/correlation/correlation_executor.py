from models import Alert
from correlation.correlation_execution_models import CorrelationInitialisationResult, CorrelationExecutionResult, CorrelationFailure

def execute_correlation(alerts: list[Alert], initialisation_result: CorrelationInitialisationResult) -> CorrelationExecutionResult:
    if initialisation_result.correlation_status == "DISABLED":
        return CorrelationExecutionResult(status="DISABLED", findings=tuple(), input_alert_count=len(alerts), failure=None)
    if initialisation_result.correlation_status == "FAILED":
        return CorrelationExecutionResult(status="FAILED", findings=tuple(), input_alert_count=len(alerts), failure=None)
    try:
        findings = initialisation_result.engine.correlate(alerts)
    except Exception as e:
        return CorrelationExecutionResult(
            status="FAILED", 
            findings=tuple(), 
            input_alert_count=len(alerts), 
            failure=CorrelationFailure(exception_type=type(e).__name__, message=str(e), stage="CORRELATION", finding_id=None)
            )
    return CorrelationExecutionResult(
        status="COMPLETED",
        findings=tuple(findings),
        input_alert_count=len(alerts),
        failure=None
    )