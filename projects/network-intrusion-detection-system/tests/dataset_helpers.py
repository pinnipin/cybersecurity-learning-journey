from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from main import (
    main,
    prepare_eligible_records,
    check_integrity,
)

from config import get_default_config
from parser import csv_parser
from validator import validate_connection

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = PROJECT_ROOT / "data" / "network_traffic_v1.csv"

RULE_ID = "UNUSUAL_DST_PORT"

def make_baseline_config(show_details=False):
    config = get_default_config()

    config.data_file_path = str(DATASET_PATH)
    config.enabled_rules = {RULE_ID}

    config.unusual_port.common_tcp_ports = {
        22, 80, 443, 8000, 8080
    }

    config.unusual_port.common_udp_ports = {53}
    config.show_alert_details = show_details

    return config


def load_records():
    assert DATASET_PATH.is_file(), (
        f"Dataset not found: {DATASET_PATH}"
    )

    return csv_parser(str(DATASET_PATH))


def categorise_records(records):
    parser_failed = []
    invalid = []
    warning = []
    valid = []

    for record in records:
        if record.connection is None:
            parser_failed.append(record)
            continue

        status, issues = validate_connection(
            record.connection
        )

        record.validation_status = status
        record.validation_issues = issues

        if status == "INVALID":
            invalid.append(record)

        elif status == "WARNING" or any(
            issue.severity == "WARNING"
            for issue in record.parser_issues
        ):
            warning.append(record)

        else:
            valid.append(record)

    check_integrity(
        records,
        parser_failed,
        invalid,
        warning,
        valid
    )

    return parser_failed, invalid, warning, valid


def get_eligible_records():
    records = load_records()

    _, _, warning, valid = categorise_records(
        records
    )

    return prepare_eligible_records(
        records,
        valid,
        warning
    )


def run_application(config=None):
    if config is None:
        config = make_baseline_config()

    captured = StringIO()

    with patch(
        "main.get_default_config",
        return_value=config
    ):
        with redirect_stdout(captured):
            main()

    return captured.getvalue()