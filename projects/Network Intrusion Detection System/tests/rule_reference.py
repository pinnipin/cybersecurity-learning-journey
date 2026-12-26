from rules.unusual_port import UnusualPortRule
from rules.high_connection_frequency import HighConnectionFrequencyRule
from rules.destination_diversity import DestinationDiversityRule

EXPECTED_RULE_ORDER = ("UNUSUAL_DST_PORT", "HIGH_CONNECTION_FREQUENCY", "DESTINATION_DIVERSITY")
EXPECTED_RULE_IDS = frozenset(EXPECTED_RULE_ORDER)
EXPECTED_RULE_TYPES = {
    "UNUSUAL_DST_PORT": UnusualPortRule,
    "HIGH_CONNECTION_FREQUENCY": HighConnectionFrequencyRule,
    "DESTINATION_DIVERSITY": DestinationDiversityRule
}
EXPECTED_DEFAULT_ENABLED_RULE_IDS = frozenset({"UNUSUAL_DST_PORT"})