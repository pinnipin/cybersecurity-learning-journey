import inspect

from rules.base import DetectionRule
from tests.rule_reference import (
    EXPECTED_RULE_ORDER,
    EXPECTED_RULE_IDS,
    EXPECTED_RULE_TYPES,
    EXPECTED_DEFAULT_ENABLED_RULE_IDS,
)
from tests.runner import run_tests

def test_expected_rule_order_is_tuple():
    assert type(EXPECTED_RULE_ORDER) is tuple


def test_expected_rule_ids_is_frozenset():
    assert type(EXPECTED_RULE_IDS) is frozenset


def test_expected_rule_types_is_dictionary():
    assert type(EXPECTED_RULE_TYPES) is dict


def test_expected_default_enabled_ids_is_frozenset():
    assert type(EXPECTED_DEFAULT_ENABLED_RULE_IDS) is frozenset


def test_expected_rule_catalogue_is_not_empty():
    assert len(EXPECTED_RULE_ORDER) > 0

def test_expected_rule_identifiers_are_strings():
    assert all(
        type(rule_id) is str
        for rule_id in EXPECTED_RULE_ORDER
    )


def test_expected_rule_identifiers_are_nonempty():
    assert all(
        rule_id.strip()
        for rule_id in EXPECTED_RULE_ORDER
    )


def test_expected_rule_order_contains_no_duplicates():
    assert len(EXPECTED_RULE_ORDER) == len(
        set(EXPECTED_RULE_ORDER)
    )


def test_expected_rule_ids_match_expected_order():
    assert EXPECTED_RULE_IDS == frozenset(
        EXPECTED_RULE_ORDER
    )

def test_expected_rule_type_keys_match_expected_ids():
    assert set(EXPECTED_RULE_TYPES) == EXPECTED_RULE_IDS


def test_expected_rule_types_are_classes():
    assert all(
        inspect.isclass(rule_type)
        for rule_type in EXPECTED_RULE_TYPES.values()
    )


def test_expected_rule_types_are_concrete_detection_rules():
    for rule_type in EXPECTED_RULE_TYPES.values():
        assert issubclass(rule_type, DetectionRule)
        assert not inspect.isabstract(rule_type)


def test_expected_rule_types_are_unique():
    rule_types = list(EXPECTED_RULE_TYPES.values())

    assert len(rule_types) == len(set(rule_types))

def test_default_enabled_rule_identifiers_are_strings():
    assert all(
        type(rule_id) is str
        for rule_id in EXPECTED_DEFAULT_ENABLED_RULE_IDS
    )


def test_default_enabled_rule_identifiers_are_nonempty():
    assert all(
        rule_id.strip()
        for rule_id in EXPECTED_DEFAULT_ENABLED_RULE_IDS
    )


def test_default_enabled_rules_are_supported():
    assert EXPECTED_DEFAULT_ENABLED_RULE_IDS.issubset(
        EXPECTED_RULE_IDS
    )

if __name__ == "__main__":
    run_tests(globals())