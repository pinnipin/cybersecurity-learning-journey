import csv
from copy import deepcopy

from models import Record, RuleFailure, DetectionResult
from config import NIDSConfig, UnusualPortConfig, HighConnectionFrequencyConfig, DestinationDiversityConfig, KnownMaliciousIPConfig
from application.application_execution_models import ApplicationExecutionResult, ApplicationFailure
from rules.base import DetectionRule
from rules.unusual_port import UnusualPortRule
from rules.high_connection_frequency import HighConnectionFrequencyRule
from rules.destination_diversity import DestinationDiversityRule
from rules.known_malicious_ip import KnownMaliciousIPRule
from parser import csv_parser
from validator import validate_connection
from reporter import generate_statistics
from normaliser import normalise_ip_addresses
from detection_engine import DetectionEngine
from detection_reporter import generate_detection_statistics
from behavioural_initialiser import initialise_behavioural_detection
from behavioural_executor import execute_behavioural_detection
from behavioural_alert_executor import execute_behavioural_alert_generation
from behavioural_reporter import generate_behavioural_statistics
from correlation.correlation_initialiser import initialise_correlation
from correlation.correlation_executor import execute_correlation
from correlation.finding_assessment_executor import execute_finding_assessment
from correlation.finding_organisation_executor import execute_finding_organisation
from correlation.correlation_reporter import generate_correlation_statistics
from exceptions import CSVHeaderError, DatasetPathError


RECOGNISED_RULES = {"UNUSUAL_DST_PORT", "HIGH_CONNECTION_FREQUENCY", "DESTINATION_DIVERSITY", "KNOWN_MALICIOUS_IP"}

def prepare_eligible_records(records: list[Record], valid_records: list[Record], warning_records: list[Record]) -> list[Record]:
    eligible_ids = set()
    for record in (valid_records + warning_records):
        eligible_ids.add(record.record_id)
    eligible = []
    for record in records:
        if record.record_id in eligible_ids:
            eligible.append(record)
    normalise_ip_addresses(eligible)
    eligible.sort(key=lambda record: record.connection.timestamp)
    return eligible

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

def create_rule(config: object, expected_class: type, rule: type[DetectionRule], rule_id: str) -> tuple[DetectionRule | None, RuleFailure | None]:
    try:
        if not isinstance(config, expected_class):
            raise TypeError(f"Config for {rule_id} is not a valid {expected_class.__name__} object")
        new_rule = rule(**vars(config))
    except Exception as e:
        return (None, RuleFailure(rule_id=rule_id, exception_type=type(e).__name__, message=str(e), stage="INITIALISATION"))
    else:
        return (new_rule, None)

def initialise_rules(config: NIDSConfig) -> tuple[list[DetectionRule], list[RuleFailure]]:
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
    failures = []
    if "UNUSUAL_DST_PORT" in config.enabled_rules:
        rule, failure = create_rule(config.unusual_port, UnusualPortConfig, UnusualPortRule, "UNUSUAL_DST_PORT")
        rules.append(rule)
        failures.append(failure)
    if "HIGH_CONNECTION_FREQUENCY" in config.enabled_rules:
        rule, failure = create_rule(config.high_connection_frequency, HighConnectionFrequencyConfig, HighConnectionFrequencyRule, "HIGH_CONNECTION_FREQUENCY")
        rules.append(rule)
        failures.append(failure)
    if "DESTINATION_DIVERSITY" in config.enabled_rules:
        rule, failure = create_rule(config.destination_diversity, DestinationDiversityConfig, DestinationDiversityRule, "DESTINATION_DIVERSITY")
        rules.append(rule)
        failures.append(failure)
    if "KNOWN_MALICIOUS_IP" in config.enabled_rules:
        rule, failure = create_rule(config.known_malicious_ip, KnownMaliciousIPConfig, KnownMaliciousIPRule, "KNOWN_MALICIOUS_IP")
        rules.append(rule)
        failures.append(failure)
    rules = [rule for rule in rules if rule is not None]
    failures = [failure for failure in failures if failure is not None]
    return (rules, failures)

def _validate_dataset_path(file_path: object) -> None:
    if type(file_path) != str:
        raise DatasetPathError("Input file path is not a valid string")
    if file_path.strip() == "":
        raise DatasetPathError("Input file path is empty or whitespace-only")
    if '\0' in file_path:
        raise DatasetPathError("Input file path contains a null character")

def execute_nids(config: NIDSConfig) -> ApplicationExecutionResult:
    config_copy = deepcopy(config)
    try:
        _validate_dataset_path(config_copy.data_file_path)
        records = csv_parser(config_copy.data_file_path)
    except (OSError, CSVHeaderError, UnicodeDecodeError, csv.Error, DatasetPathError) as e:
        failure = ApplicationFailure(stage="INGESTION", exception_type=type(e).__name__, message=str(e))
        return ApplicationExecutionResult(
            status="FAILED",
            config=config_copy,
            failure=failure,
            records=None,
            detection_result=None,
            behavioural_execution_result=None,
            behavioural_alert_execution_result=None,
            correlation_initialisation_result=None,
            correlation_execution_result=None,
            assessment_execution_result=None,
            organisation_execution_result=None,
            processing_statistics=None,
            detection_statistics=None,
            behavioural_statistics=None,
            correlation_statistics=None
            )
    parser_failed_records: list[Record] = []
    invalid_records: list[Record] = []
    warning_records: list[Record] = []
    valid_records: list[Record] = []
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
    processing_stats = generate_statistics(parser_failed_records, invalid_records, warning_records, valid_records)
    eligible = prepare_eligible_records(records, valid_records, warning_records)
    rules, failures = initialise_rules(config_copy)
    if len(rules) > 0:
        engine = DetectionEngine(rules)
    else:
        engine = None
    if engine is not None:
        alerts, execution_failures = engine.detect(eligible)
    else:
        alerts = []
        execution_failures = []
    failures.extend(execution_failures)
    detection_result = DetectionResult(alerts, failures, len(eligible), RECOGNISED_RULES.copy(), config_copy.enabled_rules.copy())
    detection_stats = generate_detection_statistics(detection_result)
    behavioural_initialisation_result = initialise_behavioural_detection(config=config_copy.behavioural_detection)
    behavioural_execution_result = execute_behavioural_detection(records=eligible, detection_result=detection_result, initialisation_result=behavioural_initialisation_result)
    behavioural_alert_execution_result = execute_behavioural_alert_generation(execution_result=behavioural_execution_result, initialisation_result=behavioural_initialisation_result)
    behavioural_stats = generate_behavioural_statistics(execution_result=behavioural_execution_result, alert_execution_result=behavioural_alert_execution_result)
    correlation_initialisation_result = initialise_correlation(config=config_copy.correlation)
    combined_alerts = alerts + list(behavioural_alert_execution_result.alerts)
    correlation_execution_result = execute_correlation(alerts=combined_alerts, initialisation_result=correlation_initialisation_result)
    finding_assessment_execution_result = execute_finding_assessment(correlation_result=correlation_execution_result, initialisation_result=correlation_initialisation_result)
    organisation_execution_result = execute_finding_organisation(correlation_result=correlation_execution_result, organisation_enabled=config_copy.correlation.organisation_enabled)
    correlation_stats = generate_correlation_statistics(correlation_result=correlation_execution_result, assessment_result=finding_assessment_execution_result, organisation_execution_result=organisation_execution_result)
    return ApplicationExecutionResult(
        status="COMPLETED",
        config=config_copy,
        failure=None,
        records=tuple(records),
        detection_result=detection_result,
        behavioural_execution_result=behavioural_execution_result,
        behavioural_alert_execution_result=behavioural_alert_execution_result,
        correlation_initialisation_result=correlation_initialisation_result,
        correlation_execution_result=correlation_execution_result,
        assessment_execution_result=finding_assessment_execution_result,
        organisation_execution_result=organisation_execution_result,
        processing_statistics=processing_stats,
        detection_statistics=detection_stats,
        behavioural_statistics=behavioural_stats,
        correlation_statistics=correlation_stats
    )