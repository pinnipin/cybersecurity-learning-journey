from correlation.correlation_execution_models import CorrelationExecutionResult, CorrelationInitialisationResult, FindingAssessmentExecutionResult, CorrelationFailure

def execute_finding_assessment(correlation_result: CorrelationExecutionResult, initialisation_result: CorrelationInitialisationResult) -> FindingAssessmentExecutionResult:
    if correlation_result.status == "DISABLED":
        return FindingAssessmentExecutionResult(status="DISABLED", eligible_finding_count=0, assessed_finding_count=0, failure=None)
    if correlation_result.status == "FAILED":
        return FindingAssessmentExecutionResult(status="SKIPPED", eligible_finding_count=0, assessed_finding_count=0, failure=None)
    if initialisation_result.prioritiser is None:
        return FindingAssessmentExecutionResult(status="FAILED", eligible_finding_count=len(correlation_result.findings), assessed_finding_count=0, failure=None)
    counter = 0
    for finding in correlation_result.findings:
        try:
            initialisation_result.prioritiser.assess_finding(finding)
        except Exception as e:
            if counter > 0:
                status = "PARTIAL"
            else:
                status = "FAILED"
            failure = CorrelationFailure(exception_type=type(e).__name__, message=str(e), stage="ASSESSMENT", finding_id=finding.finding_id)
            return FindingAssessmentExecutionResult(status=status, eligible_finding_count=len(correlation_result.findings), assessed_finding_count=counter, failure=failure)
        counter += 1
    return FindingAssessmentExecutionResult(status="COMPLETED", eligible_finding_count=len(correlation_result.findings), assessed_finding_count=counter, failure=None)