from itertools import combinations
from copy import deepcopy
from unittest.mock import patch

from config import NIDSConfig, UnusualPortConfig, HighConnectionFrequencyConfig, DestinationDiversityConfig, get_default_config
from main import initialise_rules, RECOGNISED_RULES
from rules.unusual_port import UnusualPortRule
from rules.high_connection_frequency import HighConnectionFrequencyRule
from rules.destination_diversity import DestinationDiversityRule
from tests.fixtures import make_record
from tests.runner import run_tests
from tests.exception_assertions import assert_raises as expect_exception
from tests.rule_reference import (
    EXPECTED_RULE_ORDER,
    EXPECTED_RULE_IDS,
    EXPECTED_RULE_TYPES,
)


def test_valid_configuration():
    config = get_default_config()
    rules = initialise_rules(config)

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

    assert initialise_rules(config) == []


def test_invalid_enabled_rule_config():
    config = get_default_config()
    config.unusual_port = None

    expect_exception(TypeError, initialise_rules, config)


def test_invalid_disabled_rule_config():
    config = get_default_config()
    config.enabled_rules.clear()
    config.unusual_port = None

    assert initialise_rules(config) == []


def test_constructor_error_propagation():
    config = get_default_config()
    config.unusual_port.common_tcp_ports = {-1}

    expect_exception(ValueError, initialise_rules, config)


def test_configuration_applied():
    config = get_default_config()

    config.unusual_port.common_tcp_ports = {80}
    config.unusual_port.common_udp_ports = {53}

    rule = initialise_rules(config)[0]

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
        assert initialise_rules(config) == []

        constructor.assert_not_called()


def test_independent_rule_instances():
    config = get_default_config()

    first = initialise_rules(config)
    second = initialise_rules(config)

    assert first is not second
    assert first[0] is not second[0]


def test_no_configuration_mutation():
    config = get_default_config()
    original = deepcopy(config)

    initialise_rules(config)

    assert config == original


def test_expanded_recognised_rules():
    assert RECOGNISED_RULES == set(EXPECTED_RULE_ORDER)

def test_frequency_only_initialisation():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}

    rules = initialise_rules(config)

    assert len(rules) == 1
    assert isinstance(rules[0], HighConnectionFrequencyRule)
    assert rules[0].rule_id == "HIGH_CONNECTION_FREQUENCY"


def test_port_only_initialisation():
    config = get_default_config()
    config.enabled_rules = {"UNUSUAL_DST_PORT"}

    rules = initialise_rules(config)

    assert len(rules) == 1
    assert isinstance(rules[0], UnusualPortRule)
    assert rules[0].rule_id == "UNUSUAL_DST_PORT"


def test_both_rules_initialisation():
    config = get_default_config()
    config.enabled_rules = RECOGNISED_RULES.copy()

    rules = initialise_rules(config)

    assert len(rules) == len(EXPECTED_RULE_ORDER)

    assert {rule.rule_id for rule in rules} == set(EXPECTED_RULE_ORDER)


def test_all_rules_disabled_with_expanded_registry():
    config = get_default_config()
    config.enabled_rules = set()

    rules = initialise_rules(config)

    assert rules == []


def test_multiple_rule_order():
    config = get_default_config()
    config.enabled_rules = RECOGNISED_RULES.copy()

    rules = initialise_rules(config)

    assert [rule.rule_id for rule in rules] == list(EXPECTED_RULE_ORDER)


def test_repeatable_rule_order():
    config = get_default_config()
    config.enabled_rules = RECOGNISED_RULES.copy()

    expected = list(EXPECTED_RULE_ORDER)

    for _ in range(10):
        rules = initialise_rules(config)

        assert [rule.rule_id for rule in rules] == expected


def test_frequency_constructor_arguments():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}

    config.high_connection_frequency = (
        HighConnectionFrequencyConfig(10, 15.5, 30.5)
    )

    with patch("main.HighConnectionFrequencyRule") as constructor:
        rules = initialise_rules(config)

        constructor.assert_called_once_with(10, 15.5, 30.5)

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

            rules = initialise_rules(config)

            port_constructor.assert_called_once_with(
                {80, 443},
                {53}
            )

            frequency_constructor.assert_called_once_with(
                10, 15, 30
            )

            assert rules == [
                port_constructor.return_value,
                frequency_constructor.return_value
            ]


def test_invalid_frequency_config_type():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}
    config.high_connection_frequency = None

    try:
        initialise_rules(config)
    except TypeError:
        return

    raise AssertionError("Expected TypeError")


def test_incorrect_frequency_config_class():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}

    config.high_connection_frequency = UnusualPortConfig(
        {443},
        {53}
    )

    try:
        initialise_rules(config)
    except TypeError:
        return

    raise AssertionError("Expected TypeError")


def test_frequency_parameter_validation_delegation():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}

    config.high_connection_frequency = (
        HighConnectionFrequencyConfig(0, 5, 5)
    )

    try:
        initialise_rules(config)
    except ValueError:
        return

    raise AssertionError("Expected ValueError")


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
        rules = initialise_rules(config)

        constructor.assert_not_called()

        assert len(rules) == 1
        assert isinstance(rules[0], UnusualPortRule)


def test_disabled_port_config_ignored():
    config = get_default_config()
    config.enabled_rules = {"HIGH_CONNECTION_FREQUENCY"}
    config.unusual_port = None

    with patch("main.UnusualPortRule") as constructor:
        rules = initialise_rules(config)

        constructor.assert_not_called()

        assert len(rules) == 1
        assert isinstance(
            rules[0],
            HighConnectionFrequencyRule
        )


def test_multiple_rule_instance_independence():
    config = get_default_config()
    config.enabled_rules = {"UNUSUAL_DST_PORT", "HIGH_CONNECTION_FREQUENCY"}

    first = initialise_rules(config)
    second = initialise_rules(config)

    assert first is not second
    assert len(first) == len(second) == 2

    for first_rule, second_rule in zip(first, second):
        assert first_rule is not second_rule
        assert first_rule.rule_id == second_rule.rule_id

def initialise_selected_rules(enabled_rules):
    config = get_default_config()
    config.enabled_rules = set(enabled_rules)

    return initialise_rules(config)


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

    original = deepcopy(config)

    initialise_rules(config)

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


def assert_diversity_initialisation_raises(config, expected_exception):
    expect_exception(expected_exception, initialise_rules, config)


def test_diversity_default_constructor_arguments():
    config = make_diversity_initialisation_config()

    with patch("main.DestinationDiversityRule") as constructor:
        rules = initialise_rules(config)

        constructor.assert_called_once_with(5, 5, 5)

        assert rules == [constructor.return_value]


def test_diversity_custom_constructor_arguments():
    config = make_diversity_initialisation_config(
        threshold=8,
        window=15,
        cooldown=30,
    )

    with patch("main.DestinationDiversityRule") as constructor:
        rules = initialise_rules(config)

        constructor.assert_called_once_with(8, 15, 30)

        assert rules == [constructor.return_value]


def test_diversity_fractional_constructor_arguments():
    config = make_diversity_initialisation_config(
        threshold=5,
        window=10.5,
        cooldown=2.25,
    )

    with patch("main.DestinationDiversityRule") as constructor:
        rules = initialise_rules(config)

        constructor.assert_called_once_with(5, 10.5, 2.25)

        assert rules == [constructor.return_value]


def test_diversity_zero_cooldown_forwarding():
    config = make_diversity_initialisation_config(
        threshold=5,
        window=10,
        cooldown=0,
    )

    with patch("main.DestinationDiversityRule") as constructor:
        rules = initialise_rules(config)

        constructor.assert_called_once_with(5, 10, 0)

        assert rules == [constructor.return_value]

def test_invalid_diversity_config_none():
    config = make_diversity_initialisation_config()
    config.destination_diversity = None

    assert_diversity_initialisation_raises(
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

    assert_diversity_initialisation_raises(
        config,
        TypeError,
    )


def test_incorrect_diversity_config_class():
    config = make_diversity_initialisation_config()

    config.destination_diversity = (
        HighConnectionFrequencyConfig(5, 5, 5)
    )

    assert_diversity_initialisation_raises(
        config,
        TypeError,
    )


def test_invalid_diversity_config_prevents_construction():
    config = make_diversity_initialisation_config()
    config.destination_diversity = None

    with patch("main.DestinationDiversityRule") as constructor:
        assert_diversity_initialisation_raises(
            config,
            TypeError,
        )

        constructor.assert_not_called()

def test_diversity_invalid_threshold_propagation():
    config = make_diversity_initialisation_config(
        threshold=0,
    )

    assert_diversity_initialisation_raises(
        config,
        ValueError,
    )


def test_diversity_invalid_window_propagation():
    config = make_diversity_initialisation_config(
        window=0,
    )

    assert_diversity_initialisation_raises(
        config,
        ValueError,
    )


def test_diversity_invalid_cooldown_propagation():
    config = make_diversity_initialisation_config(
        cooldown=-1,
    )

    assert_diversity_initialisation_raises(
        config,
        ValueError,
    )


def test_diversity_invalid_parameter_type_propagation():
    config = make_diversity_initialisation_config(
        threshold=True,
    )

    assert_diversity_initialisation_raises(
        config,
        TypeError,
    )

def test_disabled_diversity_invalid_config_ignored():
    config = get_default_config()
    config.enabled_rules = set()

    config.destination_diversity = None

    assert initialise_rules(config) == []


def test_disabled_diversity_invalid_parameters_ignored():
    config = get_default_config()

    config.enabled_rules = {"UNUSUAL_DST_PORT"}

    config.destination_diversity = (
        DestinationDiversityConfig(0, -1, -1)
    )

    rules = initialise_rules(config)

    assert len(rules) == 1
    assert rules[0].rule_id == "UNUSUAL_DST_PORT"


def test_disabled_diversity_constructor_not_called():
    config = get_default_config()

    config.enabled_rules = {
        "UNUSUAL_DST_PORT",
        "HIGH_CONNECTION_FREQUENCY",
    }

    with patch("main.DestinationDiversityRule") as constructor:
        rules = initialise_rules(config)

        constructor.assert_not_called()

        assert [rule.rule_id for rule in rules] == [
            "UNUSUAL_DST_PORT",
            "HIGH_CONNECTION_FREQUENCY",
        ]


def test_unknown_rule_rejected_before_diversity_construction():
    config = make_diversity_initialisation_config()

    config.enabled_rules.add("UNSUPPORTED_TEST_RULE")

    with patch("main.DestinationDiversityRule") as constructor:
        assert_diversity_initialisation_raises(
            config,
            ValueError,
        )

        constructor.assert_not_called()

if __name__ == "__main__":
    run_tests(globals())