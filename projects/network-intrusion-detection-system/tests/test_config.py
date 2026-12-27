from tests.runner import run_tests

from config import (
    NIDSConfig,
    UnusualPortConfig,
    HighConnectionFrequencyConfig,
    DestinationDiversityConfig,
    KnownMaliciousIPConfig,
    get_default_config
)

from tests.rule_reference import (
    EXPECTED_DEFAULT_ENABLED_RULE_IDS,
)

def test_configuration_structure():
    config = get_default_config()

    assert isinstance(config, NIDSConfig)
    assert isinstance(config.unusual_port, UnusualPortConfig)

    assert isinstance(config.data_file_path, str)
    assert isinstance(config.enabled_rules, set)
    assert isinstance(config.unusual_port.common_tcp_ports, set)
    assert isinstance(config.unusual_port.common_udp_ports, set)


def test_default_dataset():
    config = get_default_config()

    assert config.data_file_path == "data/network_traffic_v1.csv"


def test_default_enabled_rules():
    config = get_default_config()

    assert EXPECTED_DEFAULT_ENABLED_RULE_IDS == config.enabled_rules


def test_default_port_validity():
    config = get_default_config()

    for ports in (
        config.unusual_port.common_tcp_ports,
        config.unusual_port.common_udp_ports
    ):
        for port in ports:
            assert type(port) is int
            assert 0 <= port <= 65535


def test_independent_instances():
    a = get_default_config()
    b = get_default_config()

    assert a == b
    assert a is not b
    assert a.unusual_port is not b.unusual_port

    assert a.enabled_rules is not b.enabled_rules

    assert (
        a.unusual_port.common_tcp_ports
        is not b.unusual_port.common_tcp_ports
    )

    assert (
        a.unusual_port.common_udp_ports
        is not b.unusual_port.common_udp_ports
    )


def test_mutation_isolation():
    a = get_default_config()
    b = get_default_config()

    a.enabled_rules.clear()
    a.unusual_port.common_tcp_ports.clear()
    a.unusual_port.common_udp_ports.clear()

    assert b == get_default_config()


def test_frequency_config_structure():
    config = HighConnectionFrequencyConfig(
        connection_threshold=5,
        window_seconds=5,
        cooldown_seconds=5
    )

    assert config.connection_threshold == 5
    assert config.window_seconds == 5
    assert config.cooldown_seconds == 5


def test_default_frequency_config_type():
    config = get_default_config()

    assert isinstance(
        config.high_connection_frequency,
        HighConnectionFrequencyConfig
    )


def test_default_frequency_config_values():
    config = get_default_config()
    frequency = config.high_connection_frequency

    assert frequency.connection_threshold == 5
    assert frequency.window_seconds == 5
    assert frequency.cooldown_seconds == 5


def test_frequency_rule_disabled_by_default():
    config = get_default_config()

    assert config.enabled_rules == EXPECTED_DEFAULT_ENABLED_RULE_IDS
    if "HIGH_CONNECTION_FREQUENCY" not in EXPECTED_DEFAULT_ENABLED_RULE_IDS:
        assert "HIGH_CONNECTION_FREQUENCY" not in config.enabled_rules


def test_legacy_three_argument_constructor():
    unusual = UnusualPortConfig({80, 443}, {53})

    config = NIDSConfig(
        "test.csv",
        {"UNUSUAL_DST_PORT"},
        unusual
    )

    assert config.data_file_path == "test.csv"
    assert config.enabled_rules == {"UNUSUAL_DST_PORT"}
    assert config.unusual_port is unusual
    assert config.show_alert_details is False

    assert isinstance(
        config.high_connection_frequency,
        HighConnectionFrequencyConfig
    )


def test_legacy_four_argument_constructor():
    unusual = UnusualPortConfig({443}, {53})

    config = NIDSConfig(
        "test.csv",
        {"UNUSUAL_DST_PORT"},
        unusual,
        True
    )

    assert config.unusual_port is unusual
    assert config.show_alert_details is True

    assert isinstance(
        config.high_connection_frequency,
        HighConnectionFrequencyConfig
    )


def test_minimal_config_constructor():
    config = NIDSConfig(
        data_file_path="test.csv",
        enabled_rules=set()
    )

    assert isinstance(config.unusual_port, UnusualPortConfig)

    assert isinstance(
        config.high_connection_frequency,
        HighConnectionFrequencyConfig
    )

    assert config.show_alert_details is False
    assert config.enabled_rules == set()

    default = get_default_config()

    assert config.unusual_port == default.unusual_port
    assert (
        config.high_connection_frequency
        == default.high_connection_frequency
    )


def test_custom_frequency_config():
    frequency = HighConnectionFrequencyConfig(10, 15.5, 30.5)

    config = NIDSConfig(
        data_file_path="test.csv",
        enabled_rules={"HIGH_CONNECTION_FREQUENCY"},
        high_connection_frequency=frequency
    )

    assert config.high_connection_frequency is frequency
    assert config.high_connection_frequency.connection_threshold == 10
    assert config.high_connection_frequency.window_seconds == 15.5
    assert config.high_connection_frequency.cooldown_seconds == 30.5


def test_custom_unusual_port_preserves_frequency_default():
    unusual = UnusualPortConfig({443}, {53, 123})

    config = NIDSConfig(
        data_file_path="test.csv",
        enabled_rules={"UNUSUAL_DST_PORT"},
        unusual_port=unusual
    )

    assert config.unusual_port is unusual

    assert (
        config.high_connection_frequency
        == get_default_config().high_connection_frequency
    )


def test_custom_frequency_preserves_unusual_port_default():
    frequency = HighConnectionFrequencyConfig(10, 15, 30)

    config = NIDSConfig(
        data_file_path="test.csv",
        enabled_rules={"HIGH_CONNECTION_FREQUENCY"},
        high_connection_frequency=frequency
    )

    assert config.high_connection_frequency is frequency

    assert (
        config.unusual_port
        == get_default_config().unusual_port
    )


def test_default_frequency_object_independence():
    first = get_default_config()
    second = get_default_config()

    assert (
        first.high_connection_frequency
        is not second.high_connection_frequency
    )

    assert (
        first.high_connection_frequency
        == second.high_connection_frequency
    )


def test_frequency_mutation_isolation():
    first = get_default_config()
    second = get_default_config()

    first.high_connection_frequency.connection_threshold = 99
    first.high_connection_frequency.window_seconds = 99
    first.high_connection_frequency.cooldown_seconds = 99

    assert second.high_connection_frequency.connection_threshold == 5
    assert second.high_connection_frequency.window_seconds == 5
    assert second.high_connection_frequency.cooldown_seconds == 5


def test_direct_constructor_object_independence():
    first = NIDSConfig("first.csv", set())
    second = NIDSConfig("second.csv", set())

    assert first.unusual_port is not second.unusual_port

    assert (
        first.high_connection_frequency
        is not second.high_connection_frequency
    )

    assert (
        first.unusual_port.common_tcp_ports
        is not second.unusual_port.common_tcp_ports
    )

    assert (
        first.unusual_port.common_udp_ports
        is not second.unusual_port.common_udp_ports
    )


def test_nested_configuration_mutation_isolation():
    first = NIDSConfig("first.csv", set())
    second = NIDSConfig("second.csv", set())

    first.unusual_port.common_tcp_ports.clear()
    first.unusual_port.common_udp_ports.clear()
    first.high_connection_frequency.connection_threshold = 99

    assert second.unusual_port.common_tcp_ports == {
        22, 80, 443, 8000, 8080
    }

    assert second.unusual_port.common_udp_ports == {53}

    assert second.high_connection_frequency.connection_threshold == 5

    fresh = get_default_config()

    assert fresh.unusual_port == second.unusual_port

    assert (
        fresh.high_connection_frequency
        == second.high_connection_frequency
    )

def test_destination_diversity_config_construction():
    config = DestinationDiversityConfig(
        diversity_threshold=8,
        window_seconds=15,
        cooldown_seconds=10,
    )

    assert config.diversity_threshold == 8
    assert config.window_seconds == 15
    assert config.cooldown_seconds == 10


def test_destination_diversity_float_durations():
    config = DestinationDiversityConfig(
        diversity_threshold=5,
        window_seconds=10.5,
        cooldown_seconds=2.5,
    )

    assert config.window_seconds == 10.5
    assert config.cooldown_seconds == 2.5


def test_destination_diversity_default_config_type():
    config = get_default_config()

    assert isinstance(
        config.destination_diversity,
        DestinationDiversityConfig,
    )


def test_destination_diversity_default_values():
    config = get_default_config()

    assert config.destination_diversity.diversity_threshold == 5
    assert config.destination_diversity.window_seconds == 5
    assert config.destination_diversity.cooldown_seconds == 5


def test_destination_diversity_disabled_by_default():
    config = get_default_config()

    assert "DESTINATION_DIVERSITY" not in config.enabled_rules


def test_destination_diversity_preserves_default_enablement():
    config = get_default_config()

    assert config.enabled_rules == {"UNUSUAL_DST_PORT"}

def test_destination_diversity_default_objects_independent():
    first = get_default_config()
    second = get_default_config()

    assert (
        first.destination_diversity
        is not second.destination_diversity
    )


def test_destination_diversity_mutation_isolated():
    first = get_default_config()
    second = get_default_config()

    first.destination_diversity.diversity_threshold = 20
    first.destination_diversity.window_seconds = 30
    first.destination_diversity.cooldown_seconds = 15

    assert second.destination_diversity.diversity_threshold == 5
    assert second.destination_diversity.window_seconds == 5
    assert second.destination_diversity.cooldown_seconds == 5


def test_destination_diversity_independent_from_frequency():
    config = get_default_config()

    assert (
        config.destination_diversity
        is not config.high_connection_frequency
    )

    config.destination_diversity.window_seconds = 20
    config.destination_diversity.cooldown_seconds = 30

    assert config.high_connection_frequency.window_seconds == 5
    assert config.high_connection_frequency.cooldown_seconds == 5


def test_frequency_mutation_does_not_affect_diversity():
    config = get_default_config()

    config.high_connection_frequency.connection_threshold = 10
    config.high_connection_frequency.window_seconds = 20
    config.high_connection_frequency.cooldown_seconds = 30

    assert config.destination_diversity.diversity_threshold == 5
    assert config.destination_diversity.window_seconds == 5
    assert config.destination_diversity.cooldown_seconds == 5

def test_custom_destination_diversity_configuration():
    custom = DestinationDiversityConfig(
        diversity_threshold=10,
        window_seconds=20,
        cooldown_seconds=30,
    )

    config = NIDSConfig(
        data_file_path="test.csv",
        enabled_rules={"DESTINATION_DIVERSITY"},
        destination_diversity=custom,
    )

    assert config.destination_diversity is custom
    assert config.destination_diversity.diversity_threshold == 10
    assert config.destination_diversity.window_seconds == 20
    assert config.destination_diversity.cooldown_seconds == 30


def test_destination_diversity_preserves_minimal_construction():
    config = NIDSConfig(
        data_file_path="test.csv",
        enabled_rules=set(),
    )

    assert config.data_file_path == "test.csv"
    assert config.enabled_rules == set()

    assert isinstance(
        config.destination_diversity,
        DestinationDiversityConfig,
    )


def test_destination_diversity_preserves_positional_construction():
    unusual_port = UnusualPortConfig(
        common_tcp_ports={80, 443},
        common_udp_ports={53},
    )

    frequency = HighConnectionFrequencyConfig(
        connection_threshold=8,
        window_seconds=15,
        cooldown_seconds=10,
    )

    config = NIDSConfig(
        "test.csv",
        {"UNUSUAL_DST_PORT"},
        unusual_port,
        True,
        frequency,
    )

    assert config.data_file_path == "test.csv"
    assert config.enabled_rules == {"UNUSUAL_DST_PORT"}
    assert config.unusual_port is unusual_port
    assert config.show_alert_details is True
    assert config.high_connection_frequency is frequency

    assert isinstance(
        config.destination_diversity,
        DestinationDiversityConfig,
    )


def test_destination_diversity_defers_numerical_validation():
    config = DestinationDiversityConfig(
        diversity_threshold=0,
        window_seconds=-1,
        cooldown_seconds=-5,
    )

    assert config.diversity_threshold == 0
    assert config.window_seconds == -1
    assert config.cooldown_seconds == -5

# ========================================
# KNOWN MALICIOUS IP CONFIGURATION
# ========================================

# Test 35: Default Known Malicious IP configuration
def test_default_known_malicious_ip_config():
    configurations = (
        get_default_config(),
        NIDSConfig("test.csv", set()),
    )

    for config in configurations:
        assert isinstance(
            config.known_malicious_ip,
            KnownMaliciousIPConfig,
        )

        assert type(
            config.known_malicious_ip.malicious_ips
        ) is set

        assert (
            config.known_malicious_ip.malicious_ips
            == set()
        )

        assert (
            "KNOWN_MALICIOUS_IP"
            not in config.enabled_rules
        )

    # Preserve the existing six-argument
    # positional constructor contract.
    unusual = UnusualPortConfig(
        {80, 443},
        {53},
    )

    frequency = HighConnectionFrequencyConfig(
        8, 15, 10
    )

    diversity = DestinationDiversityConfig(
        6, 20, 10
    )

    legacy = NIDSConfig(
        "test.csv",
        {"UNUSUAL_DST_PORT"},
        unusual,
        True,
        frequency,
        diversity,
    )

    assert legacy.data_file_path == "test.csv"
    assert legacy.enabled_rules == {"UNUSUAL_DST_PORT"}
    assert legacy.unusual_port is unusual
    assert legacy.show_alert_details is True
    assert legacy.high_connection_frequency is frequency
    assert legacy.destination_diversity is diversity

    assert isinstance(
        legacy.known_malicious_ip,
        KnownMaliciousIPConfig,
    )

    assert legacy.known_malicious_ip.malicious_ips == set()


# Test 36: IOC configuration independence
def test_known_malicious_ip_config_independence():
    factories = (
        get_default_config,
        lambda: NIDSConfig("test.csv", set()),
    )

    for factory in factories:
        first = factory()
        second = factory()

        assert (
            first.known_malicious_ip
            is not second.known_malicious_ip
        )

        assert (
            first.known_malicious_ip.malicious_ips
            is not second.known_malicious_ip.malicious_ips
        )

        assert first.known_malicious_ip.malicious_ips == set()
        assert second.known_malicious_ip.malicious_ips == set()

        first.known_malicious_ip.malicious_ips.add(
            "192.0.2.100"
        )

        assert first.known_malicious_ip.malicious_ips == {
            "192.0.2.100"
        }

        assert second.known_malicious_ip.malicious_ips == set()

        fresh = factory()

        assert fresh.known_malicious_ip.malicious_ips == set()

        assert (
            fresh.known_malicious_ip
            is not first.known_malicious_ip
        )

        assert (
            fresh.known_malicious_ip.malicious_ips
            is not first.known_malicious_ip.malicious_ips
        )


# Test 37: Custom Known Malicious IP configuration
def test_custom_known_malicious_ip_config():
    supplied_ips = {
        "192.0.2.100",
        "2001:db8::100",
    }

    custom = KnownMaliciousIPConfig(
        malicious_ips=supplied_ips
    )

    config = NIDSConfig(
        data_file_path="test.csv",
        enabled_rules={"KNOWN_MALICIOUS_IP"},
        known_malicious_ip=custom,
    )

    assert config.data_file_path == "test.csv"

    assert config.enabled_rules == {
        "KNOWN_MALICIOUS_IP"
    }

    assert config.known_malicious_ip is custom

    assert config.known_malicious_ip.malicious_ips == {
        "192.0.2.100",
        "2001:db8::100",
    }

    default = get_default_config()

    assert config.unusual_port == default.unusual_port

    assert (
        config.high_connection_frequency
        == default.high_connection_frequency
    )

    assert (
        config.destination_diversity
        == default.destination_diversity
    )

    assert config.show_alert_details is False

    assert default.known_malicious_ip.malicious_ips == set()

    assert default.enabled_rules == {"UNUSUAL_DST_PORT"}

if __name__ == "__main__":
    run_tests(globals())