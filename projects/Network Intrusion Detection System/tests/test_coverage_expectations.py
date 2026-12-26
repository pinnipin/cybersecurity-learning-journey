from tests.coverage_expectations import expected_rule_coverage
from tests.runner import run_tests

def assert_coverage_value_error(
    supported,
    enabled,
    expected_failed,
    expected_message,
):
    try:
        expected_rule_coverage(
            supported,
            enabled,
            expected_failed,
        )
    except ValueError as error:
        assert str(error) == expected_message
    else:
        raise AssertionError(
            "Expected ValueError was not raised"
        )

def test_normal_execution_coverage():
    result = expected_rule_coverage(
        supported_rule_ids={"A", "B", "C"},
        enabled_rule_ids={"A", "B"},
        expected_failed_rule_ids=set(),
    )

    assert result == {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 2,
        "failed": 0,
    }

def test_partial_failure_coverage():
    result = expected_rule_coverage(
        supported_rule_ids={"A", "B", "C"},
        enabled_rule_ids={"A", "B"},
        expected_failed_rule_ids={"B"},
    )

    assert result == {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 1,
        "failed": 1,
    }

def test_complete_failure_coverage():
    result = expected_rule_coverage(
        supported_rule_ids={"A", "B", "C"},
        enabled_rule_ids={"A", "B"},
        expected_failed_rule_ids={"A", "B"},
    )

    assert result == {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 0,
        "failed": 2,
    }

def test_disabled_detection_coverage():
    result = expected_rule_coverage(
        supported_rule_ids={"A", "B", "C"},
        enabled_rule_ids=set(),
        expected_failed_rule_ids=set(),
    )

    assert result == {
        "supported": 3,
        "enabled": 0,
        "disabled": 3,
        "successful": 0,
        "failed": 0,
    }

def test_all_rules_enabled_coverage():
    result = expected_rule_coverage(
        supported_rule_ids={"A", "B", "C"},
        enabled_rule_ids={"A", "B", "C"},
        expected_failed_rule_ids=set(),
    )

    assert result == {
        "supported": 3,
        "enabled": 3,
        "disabled": 0,
        "successful": 3,
        "failed": 0,
    }

def test_empty_catalogue_coverage():
    result = expected_rule_coverage(
        supported_rule_ids=set(),
        enabled_rule_ids=set(),
        expected_failed_rule_ids=set(),
    )

    assert result == {
        "supported": 0,
        "enabled": 0,
        "disabled": 0,
        "successful": 0,
        "failed": 0,
    }

def test_single_successful_rule_coverage():
    result = expected_rule_coverage(
        supported_rule_ids={"A"},
        enabled_rule_ids={"A"},
        expected_failed_rule_ids=set(),
    )

    assert result == {
        "supported": 1,
        "enabled": 1,
        "disabled": 0,
        "successful": 1,
        "failed": 0,
    }

def test_single_failed_rule_coverage():
    result = expected_rule_coverage(
        supported_rule_ids={"A"},
        enabled_rule_ids={"A"},
        expected_failed_rule_ids={"A"},
    )

    assert result == {
        "supported": 1,
        "enabled": 1,
        "disabled": 0,
        "successful": 0,
        "failed": 1,
    }

def test_unsupported_enabled_rule_rejected():
    assert_coverage_value_error(
        supported={"A", "B"},
        enabled={"C"},
        expected_failed=set(),
        expected_message=(
            "Enabled rule IDs must be a subset of supported rule IDs"
        ),
    )

def test_mixed_supported_enabled_rules_rejected():
    assert_coverage_value_error(
        supported={"A", "B", "C"},
        enabled={"A", "D"},
        expected_failed=set(),
        expected_message=(
            "Enabled rule IDs must be a subset of supported rule IDs"
        ),
    )

def test_enabled_rule_with_empty_catalogue_rejected():
    assert_coverage_value_error(
        supported=set(),
        enabled={"A"},
        expected_failed=set(),
        expected_message=(
            "Enabled rule IDs must be a subset of supported rule IDs"
        ),
    )

def test_supported_but_disabled_failed_rule_rejected():
    assert_coverage_value_error(
        supported={"A", "B", "C"},
        enabled={"A", "B"},
        expected_failed={"C"},
        expected_message=(
            "Expected failed rule IDs must be a subset of enabled rule IDs"
        ),
    )

def test_unsupported_failed_rule_rejected():
    assert_coverage_value_error(
        supported={"A", "B", "C"},
        enabled={"A", "B"},
        expected_failed={"D"},
        expected_message=(
            "Expected failed rule IDs must be a subset of enabled rule IDs"
        ),
    )

def test_mixed_enabled_and_disabled_failed_rules_rejected():
    assert_coverage_value_error(
        supported={"A", "B", "C"},
        enabled={"A", "B"},
        expected_failed={"A", "C"},
        expected_message=(
            "Expected failed rule IDs must be a subset of enabled rule IDs"
        ),
    )

def test_failed_rule_when_detection_disabled_rejected():
    assert_coverage_value_error(
        supported={"A", "B", "C"},
        enabled=set(),
        expected_failed={"C"},
        expected_message=(
            "Expected failed rule IDs must be a subset of enabled rule IDs"
        ),
    )

def test_subset_validation_precedence():
    assert_coverage_value_error(
        supported={"A"},
        enabled={"B"},
        expected_failed={"C"},
        expected_message=(
            "Enabled rule IDs must be a subset of supported rule IDs"
        ),
    )

def test_mutable_set_compatibility():
    result = expected_rule_coverage(
        supported_rule_ids={"A", "B", "C"},
        enabled_rule_ids={"A", "B"},
        expected_failed_rule_ids={"B"},
    )

    assert result == {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 1,
        "failed": 1,
    }

def test_frozenset_compatibility():
    result = expected_rule_coverage(
        supported_rule_ids=frozenset({"A", "B", "C"}),
        enabled_rule_ids=frozenset({"A", "B"}),
        expected_failed_rule_ids=frozenset({"B"}),
    )

    assert result == {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 1,
        "failed": 1,
    }

def test_immutable_catalogue_mixed_compatibility():
    result = expected_rule_coverage(
        supported_rule_ids=frozenset({"A", "B", "C"}),
        enabled_rule_ids={"A", "B"},
        expected_failed_rule_ids=frozenset({"B"}),
    )

    assert result == {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 1,
        "failed": 1,
    }

def test_mutable_catalogue_mixed_compatibility():
    result = expected_rule_coverage(
        supported_rule_ids={"A", "B", "C"},
        enabled_rule_ids=frozenset({"A", "B"}),
        expected_failed_rule_ids={"B"},
    )

    assert result == {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 1,
        "failed": 1,
    }

def test_successful_execution_preserves_inputs():
    supported = {"A", "B", "C"}
    enabled = {"A", "B"}
    expected_failed = {"B"}

    original_supported = supported.copy()
    original_enabled = enabled.copy()
    original_failed = expected_failed.copy()

    expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    assert supported == original_supported
    assert enabled == original_enabled
    assert expected_failed == original_failed

def test_failed_execution_preserves_inputs():
    supported = {"A", "B", "C"}
    enabled = {"A", "B"}
    expected_failed = {"C"}

    original_supported = supported.copy()
    original_enabled = enabled.copy()
    original_failed = expected_failed.copy()

    assert_coverage_value_error(
        supported=supported,
        enabled=enabled,
        expected_failed=expected_failed,
        expected_message=(
            "Expected failed rule IDs must be a subset of enabled rule IDs"
        ),
    )

    assert supported == original_supported
    assert enabled == original_enabled
    assert expected_failed == original_failed

def test_coverage_results_are_repeatable():
    supported = {"A", "B", "C"}
    enabled = {"A", "B"}
    expected_failed = {"B"}

    expected = {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 1,
        "failed": 1,
    }

    for _ in range(5):
        result = expected_rule_coverage(
            supported,
            enabled,
            expected_failed,
        )

        assert result == expected

def test_coverage_output_dictionaries_are_independent():
    supported = {"A", "B", "C"}
    enabled = {"A", "B"}
    expected_failed = {"B"}

    first = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    second = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    assert first == second
    assert first is not second

def test_coverage_output_mutation_isolated():
    supported = {"A", "B", "C"}
    enabled = {"A", "B"}
    expected_failed = {"B"}

    expected = {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 1,
        "failed": 1,
    }

    first = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    second = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    first["supported"] = 999
    first["unexpected_key"] = 100
    del first["successful"]

    assert second == expected

    third = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    assert third == expected

def test_coverage_state_isolated_between_scenarios():
    first = expected_rule_coverage(
        {"A", "B", "C"},
        {"A", "B"},
        set(),
    )

    second = expected_rule_coverage(
        {"X", "Y"},
        {"X"},
        {"X"},
    )

    third = expected_rule_coverage(
        set(),
        set(),
        set(),
    )

    repeated = expected_rule_coverage(
        {"A", "B", "C"},
        {"A", "B"},
        set(),
    )

    assert first == {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 2,
        "failed": 0,
    }

    assert second == {
        "supported": 2,
        "enabled": 1,
        "disabled": 1,
        "successful": 0,
        "failed": 1,
    }

    assert third == {
        "supported": 0,
        "enabled": 0,
        "disabled": 0,
        "successful": 0,
        "failed": 0,
    }

    assert repeated == first
    assert repeated is not first

def test_supported_catalogue_expansion():
    supported = {"A", "B", "C"}
    enabled = {"A", "B"}
    expected_failed = {"B"}

    before = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    supported.update({"D", "E"})

    after = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    assert before == {
        "supported": 3,
        "enabled": 2,
        "disabled": 1,
        "successful": 1,
        "failed": 1,
    }

    assert after == {
        "supported": 5,
        "enabled": 2,
        "disabled": 3,
        "successful": 1,
        "failed": 1,
    }

def test_enabled_rule_collection_expansion():
    supported = {"A", "B", "C", "D", "E"}
    enabled = {"A", "B"}
    expected_failed = {"B"}

    before = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    enabled.update({"C", "D"})

    after = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    assert before == {
        "supported": 5,
        "enabled": 2,
        "disabled": 3,
        "successful": 1,
        "failed": 1,
    }

    assert after == {
        "supported": 5,
        "enabled": 4,
        "disabled": 1,
        "successful": 3,
        "failed": 1,
    }

def test_expected_failed_rule_collection_expansion():
    supported = {"A", "B", "C", "D", "E"}
    enabled = {"A", "B", "C", "D"}
    expected_failed = {"B"}

    before = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    expected_failed.update({"C", "D"})

    after = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    assert before == {
        "supported": 5,
        "enabled": 4,
        "disabled": 1,
        "successful": 3,
        "failed": 1,
    }

    assert after == {
        "supported": 5,
        "enabled": 4,
        "disabled": 1,
        "successful": 1,
        "failed": 3,
    }

def test_large_synthetic_rule_catalogue():
    supported = {
        f"RULE_{index}"
        for index in range(1000)
    }

    enabled = {
        f"RULE_{index}"
        for index in range(600)
    }

    expected_failed = {
        f"RULE_{index}"
        for index in range(150)
    }

    result = expected_rule_coverage(
        supported,
        enabled,
        expected_failed,
    )

    assert result == {
        "supported": 1000,
        "enabled": 600,
        "disabled": 400,
        "successful": 450,
        "failed": 150,
    }

def test_mathematical_coverage_invariants():
    for supported_count in range(11):
        supported = {
            f"RULE_{index}"
            for index in range(supported_count)
        }

        for enabled_count in range(supported_count + 1):
            enabled = {
                f"RULE_{index}"
                for index in range(enabled_count)
            }

            for failed_count in range(enabled_count + 1):
                expected_failed = {
                    f"RULE_{index}"
                    for index in range(failed_count)
                }

                result = expected_rule_coverage(
                    supported,
                    enabled,
                    expected_failed,
                )

                assert result["supported"] == supported_count
                assert result["enabled"] == enabled_count
                assert result["failed"] == failed_count

                assert result["supported"] == (
                    result["enabled"] + result["disabled"]
                )

                assert result["enabled"] == (
                    result["successful"] + result["failed"]
                )

                assert result["supported"] == (
                    result["disabled"]
                    + result["successful"]
                    + result["failed"]
                )

                assert all(
                    value >= 0
                    for value in result.values()
                )

def test_coverage_output_structure_and_types():
    result = expected_rule_coverage(
        {"A", "B", "C"},
        {"A", "B"},
        {"B"},
    )

    assert type(result) is dict

    assert set(result.keys()) == {
        "supported",
        "enabled",
        "disabled",
        "successful",
        "failed",
    }

    assert all(
        type(value) is int
        for value in result.values()
    )

if __name__ == "__main__":
    run_tests(globals())