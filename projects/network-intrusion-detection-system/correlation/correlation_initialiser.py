from config import CorrelationConfig
from correlation.correlation_execution_models import CorrelationInitialisationResult, CorrelationFailure
from correlation.correlation_engine import CorrelationEngine
from correlation.finding_prioritiser import FindingPrioritiser

def initialise_correlation(config: CorrelationConfig) -> CorrelationInitialisationResult:
    if not isinstance(config, CorrelationConfig):
        return CorrelationInitialisationResult(
            correlation_status="FAILED",
            assessment_status="FAILED",
            engine=None,
            prioritiser=None,
            failures=(CorrelationFailure(exception_type="TypeError", message="Input config is not a valid CorrelationConfig object", stage="INITIALISATION", finding_id=None),)
        )
    if type(config.enabled) != bool:
        return CorrelationInitialisationResult(
            correlation_status="FAILED",
            assessment_status="FAILED",
            engine=None,
            prioritiser=None,
            failures=(CorrelationFailure(exception_type="TypeError", message="Enabled is not a valid boolean", stage="INITIALISATION", finding_id=None),)
        )
    if not config.enabled:
        return CorrelationInitialisationResult(
            correlation_status="DISABLED",
            assessment_status="DISABLED",
            engine=None,
            prioritiser=None,
            failures=tuple()
        ) 
    engine = None
    prioritiser = None
    correlation_failed = False
    assessment_failed = False
    failures = []
    try:
        engine = CorrelationEngine()
    except Exception as e:
        failure = CorrelationFailure(exception_type=type(e).__name__, message=str(e), stage="CORRELATION_INITIALISATION", finding_id=None)
        failures.append(failure)
        correlation_failed = True
    try:
        prioritiser = FindingPrioritiser(config=config.priority)
    except Exception as e:
        failure = CorrelationFailure(exception_type=type(e).__name__, message=str(e), stage="ASSESSMENT_INITIALISATION", finding_id=None)
        failures.append(failure)
        assessment_failed=True
    return CorrelationInitialisationResult(
        correlation_status="FAILED" if correlation_failed else "SUCCESSFUL",
        assessment_status="FAILED" if assessment_failed else "SUCCESSFUL",
        engine=engine,
        prioritiser=prioritiser,
        failures=tuple(failures)
    )