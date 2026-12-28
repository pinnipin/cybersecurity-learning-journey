from models import Alert, DetectionResult, IOCContext
from behavioural_validator import validate_ioc_context

def extract_ioc_matched_record_ids(alerts: list[Alert]) -> set[str]:
    records = set()
    for alert in alerts:
        if alert.rule_id == "KNOWN_MALICIOUS_IP":
            records.update(alert.record_ids)
    return records

def determine_ioc_execution_status(result: DetectionResult) -> str:
    if "KNOWN_MALICIOUS_IP" not in result.enabled_rule_ids:
        return "DISABLED"
    if any(failure.rule_id == "KNOWN_MALICIOUS_IP" for failure in result.failures):
        return "FAILED"
    return "SUCCESSFUL"

def build_ioc_context(execution_status: str, window_contaminated: bool) -> IOCContext:
    ioc_context = IOCContext(execution_status=execution_status, window_contaminated=window_contaminated)
    validate_ioc_context(ioc_context)
    return ioc_context