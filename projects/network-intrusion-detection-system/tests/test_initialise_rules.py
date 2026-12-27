from itertools import combinations
from copy import deepcopy
from unittest.mock import patch
import warnings

from models import RuleFailure
from config import NIDSConfig, UnusualPortConfig, HighConnectionFrequencyConfig, DestinationDiversityConfig, KnownMaliciousIPConfig, get_default_config
from main import initialise_rules, RECOGNISED_RULES
from rules.unusual_port import UnusualPortRule
from rules.high_connection_frequency import HighConnectionFrequencyRule
from rules.destination_diversity import DestinationDiversityRule
from rules.known_malicious_ip import KnownMaliciousIPRule
from tests.fixtures import make_record
from tests.runner import run_tests
from tests.exception_assertions import assert_raises as expect_exception
from tests.rule_reference import (
    EXPECTED_RULE_ORDER,
    EXPECTED_RULE_IDS,
    EXPECTED_RULE_TYPES,
)


def assert_initialisation_failure(config, rule_id, expected_exception):
    rules, failures = initialise_rules(config)
    assert rules == []
    assert len(failures) == 1
    failure = failures[0]
    assert failure.rule_id == rule_id
    assert failure.exception_type == expected_exception.__name__
    assert failure.stage == "INITIALISATION"
    assert isinstance(failure.message, str)
    assert failure.message.strip()


def test_valid_configuration():
    config = get_default_config()
    rules, failures = initialise_rules(config)
    assert failures == []

    assert len(rules) == 1
    assert isinstance(rules[0], UnusualPortRule)
    assert rules[0].rule_id == "UNUSUAL_DST_PORT"


def test_invalid_config_object():
    expect_exception(TypeError, initialise_rules, None)
    expect_exception(TypeError, initialise_rules, {})


def test_invalid_enabled_rules_container():
    config = get_default_config()
    config.enabled_rules = ["UNUSUAL_DST_PORT"]

    expect_exception(TypeError, initialise_rules, config)


def test_invalid_rule_id_type():
    config = get_default_config()
    config.enabled_rules = {123}

    expect_exception(TypeError, initialise_rules, config)


def test_unknown_rule_id():
    config = get_default_config()
    config.enabled_rules = {"UNKNOWN_RULE"}

    expect_exception(ValueError, initialise_rules, config)


def test_mixed_rule_ids():
    config = get_default_config()
    config.enabled_rules = {
        "UNUSUAL_DST_PORT",
        "UNKNOWN_RULE"
    }

    expect_exception(ValueError, initialise_rules, config)


def test_all_rules_disabled():
    config = get_default_config()
    config.enabled_rules.clear()

    assert initialise_rules(config) == ([], [])


def test_invalid_enabled_rule_config():
    config = get_default_config()
    config.unusual_port = None

    assert_initialisation_failure(config, "UNUSUAL_DST_PORT", TypeError)


def test_invalid_disabled_rule_config():
    config = get_default_config()
    config.enabled_rules.clear()
    config.unusual_port = None

    assert initialise_rules(config) == ([], [])


def test_constructor_error_recorded():
    config = get_default_config()
    config.unusual_port.common_tcp_ports = {-1}

    assert_initialisation_failure(config, "UNUSUAL_DST_PORT", ValueError)


def test_configuration_applied():
    config = get_default_config()

    config.unusual_port.common_tcp_ports = {80}
    config.unusual_port.common_udp_ports = {53}

    rules, failures = initialise_rules(config)
    assert failures == []
    rule = rules[0]

    record = make_record("TEST:1")
    record.connection.protocol = "TCP"

    record.connection.dst_port = 80
    assert rule.detect([record]) == []

    record.connection.dst_port = 443
    assert len(rule.detect([record])) == 1

    record.connection.protocol = "UDP"
    record.connection.connection_state = "N/A"

    record.connection.dst_port = 53
    assert rule.detect([record]) == []

    record.connection.dst_port = 80
    assert len(rule.detect([record])) == 1


def test_validation_before_construction():
    config = get_default_config()
    config.enabled_rules.add("UNKNOWN_RULE")

    with patch("main.UnusualPortRule") as constructor:
        expect_exception(
            ValueError,
            initialise_rules,
            config
        )

        constructor.assert_not_called()


def test_disabled_rule_not_constructed():
    config = get_default_config()
    config.enabled_rules.clear()

    with patch("main.UnusualPortRule") as constructor:
        assert initialise_rules(config) == ([], [])

        constructor.assert_not_called()


def test_independent_rule_instances():
    config = get_default_config()

    first, first_failures = initialise_rules(config)
    assert first_failures == []
    second, second_failures = initialise_rules(config)
    assert second_failures == []

    assert first is not second
    assert first[0] is not second[0]


def test_no_configuration_mutation():
    config = get_default_config()
    original = deepcopy(config)

    _, failures = initialise_rules(config)
    assert failures == []

    assert config == original


def test_expanded_recognised_rules():
    assert RECOGNISED_RULES == set(EXPECTED_RULE_ORDER)

def test_frequency_only_initialisation():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}

    rules, failures = initialise_rules(config)
    assert failures == []

    assert len(rules) == 1
    assert isinstance(rules[0], HighConnectionFrequencyRule)
    assert rules[0].rule_id == "HIGH_CONNECTION_FREQUENCY"


def test_port_only_initialisation():
    config = get_default_config()
    config.enabled_rules = {"UNUSUAL_DST_PORT"}

    rules, failures = initialise_rules(config)
    assert failures == []

    assert len(rules) == 1
    assert isinstance(rules[0], UnusualPortRule)
    assert rules[0].rule_id == "UNUSUAL_DST_PORT"


def test_both_rules_initialisation():
    config = get_default_config()
    config.enabled_rules = RECOGNISED_RULES.copy()
    config.known_malicious_ip.malicious_ips = {"192.0.2.100"}

    rules, failures = initialise_rules(config)
    assert failures == []

    assert len(rules) == len(EXPECTED_RULE_ORDER)

    assert {rule.rule_id for rule in rules} == set(EXPECTED_RULE_ORDER)


def test_all_rules_disabled_with_expanded_registry():
    config = get_default_config()
    config.enabled_rules = set()

    rules, failures = initialise_rules(config)
    assert failures == []

    assert rules == []


def test_multiple_rule_order():
    config = get_default_config()
    config.enabled_rules = RECOGNISED_RULES.copy()
    config.known_malicious_ip.malicious_ips = {"192.0.2.100"}

    rules, failures = initialise_rules(config)
    assert failures == []

    assert [rule.rule_id for rule in rules] == list(EXPECTED_RULE_ORDER)


def test_repeatable_rule_order():
    config = get_default_config()
    config.enabled_rules = RECOGNISED_RULES.copy()
    config.known_malicious_ip.malicious_ips = {"192.0.2.100"}

    expected = list(EXPECTED_RULE_ORDER)

    for _ in range(10):
        rules, failures = initialise_rules(config)
        assert failures == []

        assert [rule.rule_id for rule in rules] == expected


def test_frequency_constructor_arguments():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}

    config.high_connection_frequency = (
        HighConnectionFrequencyConfig(10, 15.5, 30.5)
    )

    with patch("main.HighConnectionFrequencyRule") as constructor:
        rules, failures = initialise_rules(config)
        assert failures == []

        constructor.assert_called_once_with(connection_threshold=10, window_seconds=15.5, cooldown_seconds=30.5)

        assert rules == [constructor.return_value]


def test_both_constructor_arguments():
    config = get_default_config()

    config.enabled_rules = {
        "UNUSUAL_DST_PORT",
        "HIGH_CONNECTION_FREQUENCY",
    }

    config.unusual_port = UnusualPortConfig(
        {80, 443},
        {53}
    )

    config.high_connection_frequency = (
        HighConnectionFrequencyConfig(10, 15, 30)
    )

    with patch("main.UnusualPortRule") as port_constructor:
        with patch(
            "main.HighConnectionFrequencyRule"
        ) as frequency_constructor:

            rules, failures = initialise_rules(config)
            assert failures == []

            port_constructor.assert_called_once_with(
                common_tcp_ports={80, 443},
                common_udp_ports={53}
            )

            frequency_constructor.assert_called_once_with(
                connection_threshold=10, window_seconds=15, cooldown_seconds=30
            )

            assert rules == [
                port_constructor.return_value,
                frequency_constructor.return_value
            ]


def test_invalid_frequency_config_type():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}
    config.high_connection_frequency = None

    assert_initialisation_failure(config, "HIGH_CONNECTION_FREQUENCY", TypeError)


def test_incorrect_frequency_config_class():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}

    config.high_connection_frequency = UnusualPortConfig(
        {443},
        {53}
    )

    assert_initialisation_failure(config, "HIGH_CONNECTION_FREQUENCY", TypeError)


def test_frequency_parameter_validation_delegation():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}

    config.high_connection_frequency = (
        HighConnectionFrequencyConfig(0, 5, 5)
    )

    assert_initialisation_failure(config, "HIGH_CONNECTION_FREQUENCY", ValueError)


def test_unknown_rule_rejected_before_construction():
    config = get_default_config()

    config.enabled_rules = {
        "UNUSUAL_DST_PORT",
        "HIGH_CONNECTION_FREQUENCY",
        "UNKNOWN_RULE"
    }

    with patch("main.UnusualPortRule") as port_constructor:
        with patch(
            "main.HighConnectionFrequencyRule"
        ) as frequency_constructor:

            try:
                initialise_rules(config)
            except ValueError:
                port_constructor.assert_not_called()
                frequency_constructor.assert_not_called()
                return

    raise AssertionError("Expected ValueError")


def test_disabled_frequency_config_ignored():
    config = get_default_config()
    config.enabled_rules = {"UNUSUAL_DST_PORT"}
    config.high_connection_frequency = None

    with patch("main.HighConnectionFrequencyRule") as constructor:
        rules, failures = initialise_rules(config)
        assert failures == []

        constructor.assert_not_called()

        assert len(rules) == 1
        assert isinstance(rules[0], UnusualPortRule)


def test_disabled_port_config_ignored():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}
    config.unusual_port = None

    with patch("main.UnusualPortRule") as constructor:
        rules, failures = initialise_rules(config)
        assert failures == []

        constructor.assert_not_called()

        assert len(rules) == 1
        assert isinstance(
            rules[0],
            HighConnectionFrequencyRule
        )


def test_multiple_rule_instance_independence():
    config = get_default_config()
    config.enabled_rules = {"UNUSUAL_DST_PORT", "HIGH_CONNECTION_FREQUENCY"}

    first, first_failures = initialise_rules(config)
    assert first_failures == []
    second, second_failures = initialise_rules(config)
    assert second_failures == []

    assert first is not second
    assert len(first) == len(second) == 2

    for first_rule, second_rule in zip(first, second):
        assert first_rule is not second_rule
        assert first_rule.rule_id == second_rule.rule_id

def initialise_selected_rules(enabled_rules):
    config = get_default_config()
    config.enabled_rules = set(enabled_rules)

    config.known_malicious_ip.malicious_ips = {"192.0.2.100"}
    rules, failures = initialise_rules(config)
    assert failures == []
    return rules


def get_initialised_rule_ids(rules):
    return [rule.rule_id for rule in rules]

def test_registered_rule_collection_type():
    assert type(RECOGNISED_RULES) == set


def test_registered_rule_identifiers_complete():
    assert RECOGNISED_RULES == set(EXPECTED_RULE_ORDER)


def test_registered_rule_types_complete():
    assert RECOGNISED_RULES == EXPECTED_RULE_IDS

def test_three_rule_combination_none_enabled():
    rules = initialise_selected_rules(set())

    assert rules == []


def test_three_rule_combination_port_only():
    rules = initialise_selected_rules({
        "UNUSUAL_DST_PORT",
    })

    assert get_initialised_rule_ids(rules) == [
        "UNUSUAL_DST_PORT",
    ]


def test_three_rule_combination_frequency_only():
    rules = initialise_selected_rules({
        "HIGH_CONNECTION_FREQUENCY",
    })

    assert get_initialised_rule_ids(rules) == [
        "HIGH_CONNECTION_FREQUENCY",
    ]


def test_three_rule_combination_diversity_only():
    rules = initialise_selected_rules({
        "DESTINATION_DIVERSITY",
    })

    assert get_initialised_rule_ids(rules) == [
        "DESTINATION_DIVERSITY",
    ]


def test_three_rule_combination_port_and_frequency():
    rules = initialise_selected_rules({
        "UNUSUAL_DST_PORT",
        "HIGH_CONNECTION_FREQUENCY",
    })

    assert get_initialised_rule_ids(rules) == [
        "UNUSUAL_DST_PORT",
        "HIGH_CONNECTION_FREQUENCY",
    ]


def test_three_rule_combination_port_and_diversity():
    rules = initialise_selected_rules({
        "UNUSUAL_DST_PORT",
        "DESTINATION_DIVERSITY",
    })

    assert get_initialised_rule_ids(rules) == [
        "UNUSUAL_DST_PORT",
        "DESTINATION_DIVERSITY",
    ]


def test_three_rule_combination_frequency_and_diversity():
    rules = initialise_selected_rules({
        "HIGH_CONNECTION_FREQUENCY",
        "DESTINATION_DIVERSITY",
    })

    assert get_initialised_rule_ids(rules) == [
        "HIGH_CONNECTION_FREQUENCY",
        "DESTINATION_DIVERSITY",
    ]


def test_three_rule_combination_all_enabled():
    rules = initialise_selected_rules({
        "UNUSUAL_DST_PORT",
        "HIGH_CONNECTION_FREQUENCY",
        "DESTINATION_DIVERSITY",
    })

    assert get_initialised_rule_ids(rules) == [
        "UNUSUAL_DST_PORT",
        "HIGH_CONNECTION_FREQUENCY",
        "DESTINATION_DIVERSITY",
    ]

def test_all_rule_enablement_combinations():
    for size in range(len(EXPECTED_RULE_ORDER) + 1):
        for combination in combinations(
            EXPECTED_RULE_ORDER,
            size,
        ):
            enabled = set(combination)

            expected = [
                rule_id
                for rule_id in EXPECTED_RULE_ORDER
                if rule_id in enabled
            ]

            rules = initialise_selected_rules(enabled)
            actual = get_initialised_rule_ids(rules)

            assert actual == expected, (
                f"Enabled rules: {enabled}; "
                f"Expected: {expected}; "
                f"Actual: {actual}"
            )

def test_all_registered_rule_instances_independent():
    first = initialise_selected_rules(
        EXPECTED_RULE_ORDER
    )

    second = initialise_selected_rules(
        EXPECTED_RULE_ORDER
    )

    assert len(first) == len(second)
    assert first is not second

    assert (
        get_initialised_rule_ids(first)
        == get_initialised_rule_ids(second)
    )

    for first_rule, second_rule in zip(first, second):
        assert first_rule is not second_rule

def test_all_rule_initialisation_preserves_configuration():
    from copy import deepcopy

    config = get_default_config()
    config.enabled_rules = set(EXPECTED_RULE_ORDER)
    config.known_malicious_ip.malicious_ips = {"192.0.2.100"}

    original = deepcopy(config)

    _, failures = initialise_rules(config)
    assert failures == []

    assert config == original

def test_all_registered_rules_have_correct_types():
    rules = initialise_selected_rules(
        EXPECTED_RULE_ORDER
    )

    assert len(rules) == len(EXPECTED_RULE_ORDER)

    for rule in rules:
        expected_type = EXPECTED_RULE_TYPES[rule.rule_id]

        assert type(rule) is expected_type

def make_diversity_initialisation_config(
    threshold=5,
    window=5,
    cooldown=5,
):
    config = get_default_config()

    config.enabled_rules = {"DESTINATION_DIVERSITY"}

    config.destination_diversity = DestinationDiversityConfig(
        diversity_threshold=threshold,
        window_seconds=window,
        cooldown_seconds=cooldown,
    )

    return config


def assert_diversity_initialisation_failure(config, expected_exception):
    assert_initialisation_failure(config, "DESTINATION_DIVERSITY", expected_exception)


def test_diversity_default_constructor_arguments():
    config = make_diversity_initialisation_config()

    with patch("main.DestinationDiversityRule") as constructor:
        rules, failures = initialise_rules(config)
        assert failures == []

        constructor.assert_called_once_with(diversity_threshold=5, window_seconds=5, cooldown_seconds=5)

        assert rules == [constructor.return_value]


def test_diversity_custom_constructor_arguments():
    config = make_diversity_initialisation_config(
        threshold=8,
        window=15,
        cooldown=30,
    )

    with patch("main.DestinationDiversityRule") as constructor:
        rules, failures = initialise_rules(config)
        assert failures == []

        constructor.assert_called_once_with(diversity_threshold=8, window_seconds=15, cooldown_seconds=30)

        assert rules == [constructor.return_value]


def test_diversity_fractional_constructor_arguments():
    config = make_diversity_initialisation_config(
        threshold=5,
        window=10.5,
        cooldown=2.25,
    )

    with patch("main.DestinationDiversityRule") as constructor:
        rules, failures = initialise_rules(config)
        assert failures == []

        constructor.assert_called_once_with(diversity_threshold=5, window_seconds=10.5, cooldown_seconds=2.25)

        assert rules == [constructor.return_value]


def test_diversity_zero_cooldown_forwarding():
    config = make_diversity_initialisation_config(
        threshold=5,
        window=10,
        cooldown=0,
    )

    with patch("main.DestinationDiversityRule") as constructor:
        rules, failures = initialise_rules(config)
        assert failures == []

        constructor.assert_called_once_with(diversity_threshold=5, window_seconds=10, cooldown_seconds=0)

        assert rules == [constructor.return_value]

def test_invalid_diversity_config_none():
    config = make_diversity_initialisation_config()
    config.destination_diversity = None

    assert_diversity_initialisation_failure(
        config,
        TypeError,
    )


def test_invalid_diversity_config_dictionary():
    config = make_diversity_initialisation_config()

    config.destination_diversity = {
        "diversity_threshold": 5,
        "window_seconds": 5,
        "cooldown_seconds": 5,
    }

    assert_diversity_initialisation_failure(
        config,
        TypeError,
    )


def test_incorrect_diversity_config_class():
    config = make_diversity_initialisation_config()

    config.destination_diversity = (
        HighConnectionFrequencyConfig(5, 5, 5)
    )

    assert_diversity_initialisation_failure(
        config,
        TypeError,
    )


def test_invalid_diversity_config_prevents_construction():
    config = make_diversity_initialisation_config()
    config.destination_diversity = None

    with patch("main.DestinationDiversityRule") as constructor:
        assert_diversity_initialisation_failure(
            config,
            TypeError,
        )

        constructor.assert_not_called()

def test_diversity_invalid_threshold_recorded():
    config = make_diversity_initialisation_config(
        threshold=0,
    )

    assert_diversity_initialisation_failure(
        config,
        ValueError,
    )


def test_diversity_invalid_window_recorded():
    config = make_diversity_initialisation_config(
        window=0,
    )

    assert_diversity_initialisation_failure(
        config,
        ValueError,
    )


def test_diversity_invalid_cooldown_recorded():
    config = make_diversity_initialisation_config(
        cooldown=-1,
    )

    assert_diversity_initialisation_failure(
        config,
        ValueError,
    )


def test_diversity_invalid_parameter_type_recorded():
    config = make_diversity_initialisation_config(
        threshold=True,
    )

    assert_diversity_initialisation_failure(
        config,
        TypeError,
    )

def test_disabled_diversity_invalid_config_ignored():
    config = get_default_config()
    config.enabled_rules = set()

    config.destination_diversity = None

    assert initialise_rules(config) == ([], [])


def test_disabled_diversity_invalid_parameters_ignored():
    config = get_default_config()

    config.enabled_rules = {"UNUSUAL_DST_PORT"}

    config.destination_diversity = (
        DestinationDiversityConfig(0, -1, -1)
    )

    rules, failures = initialise_rules(config)
    assert failures == []

    assert len(rules) == 1
    assert rules[0].rule_id == "UNUSUAL_DST_PORT"


def test_disabled_diversity_constructor_not_called():
    config = get_default_config()

    config.enabled_rules = {
        "UNUSUAL_DST_PORT",
        "HIGH_CONNECTION_FREQUENCY",
    }

    with patch("main.DestinationDiversityRule") as constructor:
        rules, failures = initialise_rules(config)
        assert failures == []

        constructor.assert_not_called()

        assert [rule.rule_id for rule in rules] == [
            "UNUSUAL_DST_PORT",
            "HIGH_CONNECTION_FREQUENCY",
        ]


def test_unknown_rule_rejected_before_diversity_construction():
    config = make_diversity_initialisation_config()

    config.enabled_rules.add("UNSUPPORTED_TEST_RULE")

    with patch("main.DestinationDiversityRule") as constructor:
        expect_exception(ValueError, initialise_rules, config)

        constructor.assert_not_called()


# ========================================
# INITIALISATION FAILURE ISOLATION HELPERS
# ========================================

def make_all_rules_initialisation_config():
    config = get_default_config()

    config.enabled_rules = set(EXPECTED_RULE_ORDER)

    config.known_malicious_ip = KnownMaliciousIPConfig(
        malicious_ips={"192.0.2.100"}
    )

    return config


def assert_initialisation_outcome(
    config,
    rules,
    failures,
    expected_failed_rule_ids,
):
    expected_failed_rule_ids = set(
        expected_failed_rule_ids
    )

    assert expected_failed_rule_ids <= config.enabled_rules

    expected_successful_order = [
        rule_id
        for rule_id in EXPECTED_RULE_ORDER
        if rule_id in config.enabled_rules
        and rule_id not in expected_failed_rule_ids
    ]

    expected_failure_order = [
        rule_id
        for rule_id in EXPECTED_RULE_ORDER
        if rule_id in expected_failed_rule_ids
    ]

    assert type(rules) is list
    assert type(failures) is list

    assert all(rule is not None for rule in rules)
    assert all(failure is not None for failure in failures)

    successful_ids = [
        rule.rule_id for rule in rules
    ]

    failed_ids = [
        failure.rule_id for failure in failures
    ]

    assert successful_ids == expected_successful_order, (
        f"Expected successful rules: "
        f"{expected_successful_order}; "
        f"Actual: {successful_ids}"
    )

    assert failed_ids == expected_failure_order, (
        f"Expected failed rules: "
        f"{expected_failure_order}; "
        f"Actual: {failed_ids}"
    )

    assert set(successful_ids).isdisjoint(failed_ids)

    assert (
        set(successful_ids) | set(failed_ids)
        == config.enabled_rules
    )

    assert (
        len(rules) + len(failures)
        == len(config.enabled_rules)
    )

    for rule in rules:
        assert type(rule) is EXPECTED_RULE_TYPES[
            rule.rule_id
        ]

    for failure in failures:
        assert isinstance(failure, RuleFailure)
        assert failure.stage == "INITIALISATION"

        assert isinstance(failure.exception_type, str)
        assert failure.exception_type.strip()

        assert isinstance(failure.message, str)
        assert failure.message.strip()


# ========================================
# KNOWN MALICIOUS IP INITIALISATION
# ========================================

# Test 63: Successful IOC configuration application
def test_known_malicious_ip_initialisation():
    config = get_default_config()

    config.enabled_rules = {"KNOWN_MALICIOUS_IP"}

    config.known_malicious_ip = KnownMaliciousIPConfig(
        malicious_ips={
            "192.0.2.100",
            "2001:0DB8:0000:0000:0000:0000:0000:0100",
        }
    )

    original = deepcopy(config)

    rules, failures = initialise_rules(config)

    assert_initialisation_outcome(
        config,
        rules,
        failures,
        set(),
    )

    assert len(rules) == 1

    rule = rules[0]

    assert isinstance(rule, KnownMaliciousIPRule)

    source_match = make_record("TEST:1")
    source_match.connection.src_ip = "192.0.2.100"
    source_match.connection.dst_ip = "198.51.100.10"

    destination_match = make_record("TEST:2")
    destination_match.connection.src_ip = "192.0.2.10"
    destination_match.connection.dst_ip = "2001:db8::100"

    non_match = make_record("TEST:3")
    non_match.connection.src_ip = "192.0.2.10"
    non_match.connection.dst_ip = "198.51.100.10"

    alerts = rule.detect([
        source_match,
        destination_match,
        non_match,
    ])

    assert len(alerts) == 2

    assert [alert.record_ids for alert in alerts] == [
        ["TEST:1"],
        ["TEST:2"],
    ]

    assert all(
        alert.rule_id == "KNOWN_MALICIOUS_IP"
        for alert in alerts
    )

    assert all(
        alert.severity == "HIGH"
        for alert in alerts
    )

    assert alerts[0].message == (
        "Threat intelligence match: "
        "source IP 192.0.2.100"
    )

    assert alerts[1].message == (
        "Threat intelligence match: "
        "destination IP 2001:db8::100"
    )

    assert config == original


# Test 64: Disabled IOC configuration isolation
def test_disabled_malicious_ip_config_ignored():
    invalid_configurations = (
        None,
        {"malicious_ips": {"192.0.2.100"}},
        KnownMaliciousIPConfig(set()),
        KnownMaliciousIPConfig({"not-an-ip"}),
    )

    for invalid_config in invalid_configurations:
        config = get_default_config()

        config.enabled_rules = {
            "UNUSUAL_DST_PORT",
            "HIGH_CONNECTION_FREQUENCY",
            "DESTINATION_DIVERSITY",
        }

        config.known_malicious_ip = invalid_config

        original = deepcopy(config)

        with patch(
            "main.KnownMaliciousIPRule"
        ) as constructor:

            with warnings.catch_warnings(
                record=True
            ) as captured:
                warnings.simplefilter("always")

                rules, failures = initialise_rules(config)

            constructor.assert_not_called()

        assert captured == []

        assert_initialisation_outcome(
            config,
            rules,
            failures,
            set(),
        )

        assert len(rules) == 3
        assert config == original


# Test 65: Empty IOC configuration failure
def test_empty_malicious_ip_initialisation_failure():
    config = get_default_config()

    config.enabled_rules = {"KNOWN_MALICIOUS_IP"}

    assert config.known_malicious_ip.malicious_ips == set()

    original = deepcopy(config)

    with warnings.catch_warnings(
        record=True
    ) as captured:
        warnings.simplefilter("always")

        rules, failures = initialise_rules(config)

    assert captured == []

    assert_initialisation_outcome(
        config,
        rules,
        failures,
        {"KNOWN_MALICIOUS_IP"},
    )

    assert rules == []
    assert len(failures) == 1

    failure = failures[0]

    assert failure.exception_type == "ValueError"
    assert failure.message == "No valid malicious IPs supplied"

    assert config == original


# Test 66: Entirely invalid IOC configuration
def test_invalid_malicious_ips_initialisation_failure():
    config = get_default_config()

    config.enabled_rules = {"KNOWN_MALICIOUS_IP"}

    config.known_malicious_ip = KnownMaliciousIPConfig(
        malicious_ips={
            "not-an-ip",
            "999.999.999.999",
            123,
        }
    )

    original = deepcopy(config)

    with warnings.catch_warnings(
        record=True
    ) as captured:
        warnings.simplefilter("always")

        rules, failures = initialise_rules(config)

    assert len(captured) == 3

    assert all(
        warning.category is UserWarning
        for warning in captured
    )

    assert {
        str(warning.message)
        for warning in captured
    } == {
        "Malicious IP not-an-ip is not a valid IP address",
        "Malicious IP 999.999.999.999 is not a valid IP address",
        "Malicious IP 123 is not a string",
    }

    assert_initialisation_outcome(
        config,
        rules,
        failures,
        {"KNOWN_MALICIOUS_IP"},
    )

    assert rules == []
    assert len(failures) == 1

    failure = failures[0]

    assert failure.exception_type == "ValueError"
    assert failure.message == "No valid malicious IPs supplied"

    assert config == original


# Test 67: Partially valid IOC configuration
def test_partially_valid_malicious_ip_initialisation():
    config = make_all_rules_initialisation_config()

    config.known_malicious_ip.malicious_ips = {
        "192.0.2.100",
        "not-an-ip",
        123,
    }

    original = deepcopy(config)

    with warnings.catch_warnings(
        record=True
    ) as captured:
        warnings.simplefilter("always")

        rules, failures = initialise_rules(config)

    assert len(captured) == 2

    assert all(
        warning.category is UserWarning
        for warning in captured
    )

    assert {
        str(warning.message)
        for warning in captured
    } == {
        "Malicious IP not-an-ip is not a valid IP address",
        "Malicious IP 123 is not a string",
    }

    assert_initialisation_outcome(
        config,
        rules,
        failures,
        set(),
    )

    assert len(rules) == 4
    assert failures == []

    rule = next(
        rule for rule in rules
        if rule.rule_id == "KNOWN_MALICIOUS_IP"
    )

    record = make_record("TEST:1")
    record.connection.src_ip = "192.0.2.100"
    record.connection.dst_ip = "198.51.100.10"

    alerts = rule.detect([record])

    assert len(alerts) == 1

    assert alerts[0].rule_id == "KNOWN_MALICIOUS_IP"
    assert alerts[0].record_ids == ["TEST:1"]
    assert alerts[0].severity == "HIGH"

    assert alerts[0].message == (
        "Threat intelligence match: "
        "source IP 192.0.2.100"
    )

    assert config == original


# ========================================
# SYSTEM-WIDE INITIALISATION FAILURE ISOLATION
# ========================================

# Test 68: Individual rule failure isolation
def test_initialisation_failure_isolation():
    scenarios = (
        (
            "UNUSUAL_DST_PORT",
            "unusual_port",
            "UnusualPortConfig",
        ),
        (
            "HIGH_CONNECTION_FREQUENCY",
            "high_connection_frequency",
            "HighConnectionFrequencyConfig",
        ),
        (
            "DESTINATION_DIVERSITY",
            "destination_diversity",
            "DestinationDiversityConfig",
        ),
        (
            "KNOWN_MALICIOUS_IP",
            "known_malicious_ip",
            "KnownMaliciousIPConfig",
        ),
    )

    for rule_id, attribute, expected_class in scenarios:
        config = make_all_rules_initialisation_config()

        setattr(config, attribute, None)

        original = deepcopy(config)

        rules, failures = initialise_rules(config)

        assert_initialisation_outcome(
            config,
            rules,
            failures,
            {rule_id},
        )

        assert len(rules) == 3, (
            f"Failure isolation unsuccessful for {rule_id}"
        )

        assert len(failures) == 1

        failure = failures[0]

        assert failure.rule_id == rule_id
        assert failure.exception_type == "TypeError"

        assert failure.message == (
            f"Config for {rule_id} is not a valid "
            f"{expected_class} object"
        )

        assert config == original

    # Verify isolation of a real constructor validation
    # failure, rather than only configuration type errors.
    config = make_all_rules_initialisation_config()

    config.known_malicious_ip.malicious_ips.clear()

    original = deepcopy(config)

    rules, failures = initialise_rules(config)

    assert_initialisation_outcome(
        config,
        rules,
        failures,
        {"KNOWN_MALICIOUS_IP"},
    )

    assert len(rules) == 3
    assert len(failures) == 1

    assert failures[0].exception_type == "ValueError"

    assert failures[0].message == (
        "No valid malicious IPs supplied"
    )

    assert config == original


# Test 69: Multiple independent initialisation failures
def test_multiple_initialisation_failures():
    config = make_all_rules_initialisation_config()

    original = deepcopy(config)

    port_message = (
        "Simulated unusual port constructor failure: "
        "complete diagnostic message retained."
    )

    diversity_message = (
        "Simulated diversity constructor failure:\n"
        "Additional diagnostic information."
    )

    with (
        patch(
            "main.UnusualPortRule",
            side_effect=RuntimeError(port_message),
        ) as port_constructor,
        patch(
            "main.DestinationDiversityRule",
            side_effect=ValueError(diversity_message),
        ) as diversity_constructor,
    ):
        rules, failures = initialise_rules(config)

        port_constructor.assert_called_once_with(
            common_tcp_ports={22, 80, 443, 8000, 8080},
            common_udp_ports={53},
        )

        diversity_constructor.assert_called_once_with(
            diversity_threshold=5,
            window_seconds=5,
            cooldown_seconds=5,
        )

    assert_initialisation_outcome(
        config,
        rules,
        failures,
        {
            "UNUSUAL_DST_PORT",
            "DESTINATION_DIVERSITY",
        },
    )

    assert len(rules) == 2
    assert len(failures) == 2

    assert failures[0].rule_id == "UNUSUAL_DST_PORT"
    assert failures[0].exception_type == "RuntimeError"
    assert failures[0].message == port_message

    assert failures[1].rule_id == "DESTINATION_DIVERSITY"
    assert failures[1].exception_type == "ValueError"
    assert failures[1].message == diversity_message

    assert config == original

    # Removing the simulated constructor failures
    # must allow a subsequent initialisation to succeed.
    recovered_rules, recovered_failures = initialise_rules(
        config
    )

    assert_initialisation_outcome(
        config,
        recovered_rules,
        recovered_failures,
        set(),
    )

    assert len(recovered_rules) == 4
    assert recovered_failures == []

    assert len(rules) == 2
    assert len(failures) == 2
    assert config == original


# Test 70: Complete initialisation failure
def test_all_rules_initialisation_failure():
    config = make_all_rules_initialisation_config()

    config.unusual_port = None

    config.high_connection_frequency.connection_threshold = 0

    config.destination_diversity.diversity_threshold = 0

    config.known_malicious_ip.malicious_ips.clear()

    original = deepcopy(config)

    rules, failures = initialise_rules(config)

    assert_initialisation_outcome(
        config,
        rules,
        failures,
        set(EXPECTED_RULE_ORDER),
    )

    assert rules == []
    assert len(failures) == 4

    assert [
        failure.exception_type
        for failure in failures
    ] == [
        "TypeError",
        "ValueError",
        "ValueError",
        "ValueError",
    ]

    assert failures[0].message == (
        "Config for UNUSUAL_DST_PORT is not a valid "
        "UnusualPortConfig object"
    )

    assert failures[3].message == (
        "No valid malicious IPs supplied"
    )

    assert config == original

if __name__ == "__main__":
    run_tests(globals())