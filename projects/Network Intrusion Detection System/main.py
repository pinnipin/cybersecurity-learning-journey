from rules.base import DetectionRule
from models import Record, DetectionResult
from parser import csv_parser
from validator import validate_connection
from reporter import generate_statistics, format_report
from config import NIDSConfig, UnusualPortConfig, HighConnectionFrequencyConfig, DestinationDiversityConfig, get_default_config
from rules.unusual_port import UnusualPortRule
from rules.high_connection_frequency import HighConnectionFrequencyRule
from rules.destination_diversity import DestinationDiversityRule
from detection_engine import DetectionEngine
from detection_reporter import generate_detection_statistics, format_detection_report

RECOGNISED_RULES = {"UNUSUAL_DST_PORT", "HIGH_CONNECTION_FREQUENCY", "DESTINATION_DIVERSITY"}

def check_integrity(records: list[Record], parser_failed_records: list[Record], invalid_records: list[Record], warning_records: list[Record], valid_records: list[Record]) -> None:
    record_ids = set()
    for record in records:
        if record.record_id in record_ids:
            raise RuntimeError("Duplicate ID found in original records list")
        record_ids.add(record.record_id)
    combined = parser_failed_records + invalid_records + warning_records + valid_records
    if len(records) != len(combined):
        raise RuntimeError("Total categorised count does not match uncategorised count")
    categorised_ids = set()
    for record in combined:
        if record.record_id in categorised_ids:
            raise RuntimeError("Duplicate ID found in categorised record lists")
        categorised_ids.add(record.record_id)
    if record_ids != categorised_ids:
        raise RuntimeError("Categorised IDs do not match uncategorised IDs")

def prepare_eligible_records(records: list[Record], valid_records: list[Record], warning_records: list[Record]) -> list[Record]:
    eligible_ids = set()
    for record in (valid_records + warning_records):
        eligible_ids.add(record.record_id)
    eligible = []
    for record in records:
        if record.record_id in eligible_ids:
            eligible.append(record)
    eligible.sort(key=lambda record: record.connection.timestamp)
    return eligible

def initialise_rules(config: NIDSConfig) -> list[DetectionRule]:
    if not isinstance(config, NIDSConfig):
        raise TypeError("Config is not a valid NIDSConfig object")
    if type(config.enabled_rules) != set:
        raise TypeError("Enabled rules are not stored in a set")
    for rule in config.enabled_rules:
        if type(rule) != str:
            raise TypeError("Enabled rule ID is not a string")
        if rule not in RECOGNISED_RULES:
            raise ValueError("Enabled rule is not in recognised rule list")
    rules = []
    if "UNUSUAL_DST_PORT" in config.enabled_rules:
        if isinstance(config.unusual_port, UnusualPortConfig):
            rules.append(UnusualPortRule(config.unusual_port.common_tcp_ports, config.unusual_port.common_udp_ports))
        else:
            raise TypeError("Config for unusual port detection rule is not a valid UnusualPortConfig object")
    if "HIGH_CONNECTION_FREQUENCY" in config.enabled_rules:
        if isinstance(config.high_connection_frequency, HighConnectionFrequencyConfig):
            rules.append(HighConnectionFrequencyRule(config.high_connection_frequency.connection_threshold, config.high_connection_frequency.window_seconds, config.high_connection_frequency.cooldown_seconds))
        else:
            raise TypeError("Config for high connection frequency rule is not a valid HighConnectionFrequencyConfig object")
    if "DESTINATION_DIVERSITY" in config.enabled_rules:
        if isinstance(config.destination_diversity, DestinationDiversityConfig):
            rules.append(DestinationDiversityRule(config.destination_diversity.diversity_threshold, config.destination_diversity.window_seconds, config.destination_diversity.cooldown_seconds))
        else:
            raise TypeError("Config for destination diversity rule is not a valid DestinationDiversityConfig object")
    return rules

def main():
    config = get_default_config()
    rules = initialise_rules(config)
    file_path = config.data_file_path
    if len(rules) > 0:
        engine = DetectionEngine(rules)
    else:
        engine = None
    parser_failed_records: list[Record] = []
    invalid_records: list[Record] = []
    warning_records: list[Record] = []
    valid_records: list[Record] = []
    records: list[Record] = csv_parser(file_path)
    for record in records:
        if record.connection is None:
            parser_failed_records.append(record)
        else:
            validation_status, validation_issues = validate_connection(record.connection)
            record.validation_status = validation_status
            record.validation_issues = validation_issues
            if validation_status == "INVALID":
                invalid_records.append(record)
            elif validation_status == "WARNING" or any(parser_issue.severity == "WARNING" for parser_issue in record.parser_issues):
                warning_records.append(record)
            else:
                valid_records.append(record)
    check_integrity(records, parser_failed_records, invalid_records, warning_records, valid_records)
    stats = generate_statistics(parser_failed_records, invalid_records, warning_records, valid_records)
    report = format_report(stats)
    print(report)
    eligible = prepare_eligible_records(records, valid_records, warning_records)
    if engine is not None:
        alerts, failures = engine.detect(eligible)
    else:
        alerts = []
        failures = []
    result = DetectionResult(alerts, failures, len(eligible), RECOGNISED_RULES.copy(), config.enabled_rules.copy())
    detection_stats = generate_detection_statistics(result)
    detection_report = format_detection_report(detection_stats, result, config.show_alert_details)
    print(detection_report)

if __name__ == "__main__":
    main()