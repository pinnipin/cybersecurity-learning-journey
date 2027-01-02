from correlation.correlation_execution_models import CorrelationExecutionResult, FindingOrganisationExecutionResult, CorrelationFailure
from correlation.finding_organiser import FindingOrganiser

def execute_finding_organisation(correlation_result: CorrelationExecutionResult, organisation_enabled: bool) -> FindingOrganisationExecutionResult:
    if type(organisation_enabled) != bool:
        return FindingOrganisationExecutionResult(
            status="FAILED", 
            organisation_result=None, 
            failure=CorrelationFailure(exception_type="TypeError", message="Organisation enabled flag is not a valid boolean", stage="ORGANISATION", finding_id=None)
            )
    if not organisation_enabled:
        return FindingOrganisationExecutionResult(
            status="DISABLED", 
            organisation_result=None, 
            failure=None
            )
    if correlation_result.status == "DISABLED":
        return FindingOrganisationExecutionResult(
            status="DISABLED", 
            organisation_result=None, 
            failure=None
            )
    if correlation_result.status == "FAILED":
        return FindingOrganisationExecutionResult(
            status="SKIPPED", 
            organisation_result=None, 
            failure=None
            )
    try:
        organiser = FindingOrganiser()
        organisation_result = organiser.organise(list(correlation_result.findings))
    except Exception as e:
        return FindingOrganisationExecutionResult(
            status="FAILED", 
            organisation_result=None, 
            failure=CorrelationFailure(exception_type=type(e).__name__, message=str(e), stage="ORGANISATION", finding_id=None)
            )
    return FindingOrganisationExecutionResult(
        status="COMPLETED", 
        organisation_result=organisation_result, 
        failure=None
        )