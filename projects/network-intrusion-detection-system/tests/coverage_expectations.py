def expected_rule_coverage(supported_rule_ids: set[str] | frozenset[str], enabled_rule_ids: set[str] | frozenset[str], expected_failed_rule_ids: set[str] | frozenset[str]) -> dict[str, int]:
    if not enabled_rule_ids.issubset(supported_rule_ids):
        raise ValueError("Enabled rule IDs must be a subset of supported rule IDs")
    if not expected_failed_rule_ids.issubset(enabled_rule_ids):
        raise ValueError("Expected failed rule IDs must be a subset of enabled rule IDs")
    output = {
        "supported": len(supported_rule_ids),
        "enabled": len(enabled_rule_ids),
        "disabled": len(supported_rule_ids) - len(enabled_rule_ids),
        "successful": len(enabled_rule_ids) - len(expected_failed_rule_ids),
        "failed": len(expected_failed_rule_ids)
    }
    return output