import argparse
import sys

from config import get_default_config
from reporter import format_report
from detection_reporter import format_detection_report
from behavioural_reporter import  format_behavioural_report
from correlation.correlation_reporter import format_correlation_report
from config_loader import ConfigurationLoadResult, load_config
from application.application_executor import execute_nids

def _parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="NIDS")
    parser.add_argument("-c", "--config", type=str, default=None, help="Target config file path")
    args = parser.parse_args()
    return args

def _select_configuration(config_path: str | None) -> ConfigurationLoadResult:
    if config_path is None:
        config = get_default_config()
        return ConfigurationLoadResult(config=config, warnings=tuple())
    return load_config(config_path)

def main():
    file_path = _parse_arguments().config
    try:
        load_result = _select_configuration(file_path)
    except (OSError, ValueError, TypeError) as e:
        print(f"Configuration loading failed: {e}", file=sys.stderr)
        sys.exit(1)
    if load_result.warnings:
        print("CONFIGURATION WARNINGS")
        for warning in load_result.warnings:
            print(f"- {warning}")
        print()
    config = load_result.config
    application_execution_result = execute_nids(config)
    if application_execution_result.status == "FAILED":
        failure = application_execution_result.failure
        print("NIDS execution failed", file=sys.stderr)
        print(f"Stage: {failure.stage}", file=sys.stderr)
        print(f"Exception type: {failure.exception_type}", file=sys.stderr)
        print(f"Message: {failure.message}", file=sys.stderr)
        sys.exit(1)
    processing_report = format_report(statistics=application_execution_result.processing_statistics)
    detection_report = format_detection_report(statistics=application_execution_result.detection_statistics, result=application_execution_result.detection_result, show_alert_details=application_execution_result.config.show_alert_details)
    behavioural_report = format_behavioural_report(
        stats=application_execution_result.behavioural_statistics,
        execution_result=application_execution_result.behavioural_execution_result,
        alert_execution_result=application_execution_result.behavioural_alert_execution_result,
        show_alert_details=application_execution_result.config.show_alert_details)
    correlation_report = format_correlation_report(stats=application_execution_result.correlation_statistics, 
                                                   initialisation_result=application_execution_result.correlation_initialisation_result, 
                                                   correlation_result=application_execution_result.correlation_execution_result, 
                                                   assessment_result=application_execution_result.assessment_execution_result, 
                                                   show_finding_details=application_execution_result.config.show_finding_details,
                                                   organisation_execution_result=application_execution_result.organisation_execution_result)
    print(processing_report)
    print(detection_report)
    print(behavioural_report)
    print(correlation_report)

if __name__ == "__main__":
    main()