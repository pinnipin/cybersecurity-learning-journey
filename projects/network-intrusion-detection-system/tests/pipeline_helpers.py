from contextlib import contextmanager
from unittest.mock import patch

from config import get_default_config


def make_pipeline_config():
    config = get_default_config()

    config.enabled_rules = {"UNUSUAL_DST_PORT"}

    config.unusual_port.common_tcp_ports = {
        22, 80, 443, 8000, 8080
    }

    config.unusual_port.common_udp_ports = {53}

    return config


@contextmanager
def mock_pipeline(records, config=None):
    if config is None:
        config = make_pipeline_config()

    with (
        patch(
            "main.get_default_config",
            return_value=config
        ),
        patch(
            "main.csv_parser",
            return_value=records
        ) as parser,
        patch("main.DetectionEngine") as engine_class,
        patch("builtins.print") as printer
    ):
        engine = engine_class.return_value
        engine.detect.return_value = ([], [])

        yield parser, engine_class, engine, printer