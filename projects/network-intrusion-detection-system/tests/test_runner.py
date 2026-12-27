from contextlib import redirect_stdout
from io import StringIO

from tests.runner import discover_tests, run_tests

def make_namespace(**entries):
    return {
        "__name__": "simulated_test_module",
        **entries,
    }


def make_test_function(
    name="test_example",
    module="simulated_test_module",
    action=None,
):
    def simulated_function():
        if action is not None:
            action()

    simulated_function.__name__ = name
    simulated_function.__module__ = module

    return simulated_function


def capture_runner_output(namespace):
    output = StringIO()

    with redirect_stdout(output):
        run_tests(namespace)

    return output.getvalue()

def test_discover_single_local_function():
    function = make_test_function()

    namespace = make_namespace(
        test_example=function,
    )

    assert discover_tests(namespace) == [function]


def test_discover_multiple_local_functions():
    first = make_test_function("test_first")
    second = make_test_function("test_second")

    namespace = make_namespace(
        test_first=first,
        test_second=second,
    )

    assert discover_tests(namespace) == [
        first,
        second,
    ]


def test_discover_excludes_helper_functions():
    helper = make_test_function("make_record")

    namespace = make_namespace(
        make_record=helper,
    )

    assert discover_tests(namespace) == []


def test_discover_excludes_imported_functions():
    imported = make_test_function(
        name="test_imported",
        module="another_test_module",
    )

    namespace = make_namespace(
        test_imported=imported,
    )

    assert discover_tests(namespace) == []


def test_discover_excludes_non_function_values():
    namespace = make_namespace(
        test_number=10,
        test_string="example",
        test_list=[],
        test_dictionary={},
        test_none=None,
    )

    assert discover_tests(namespace) == []


def test_discover_excludes_classes():
    class TestCandidate:
        pass

    namespace = make_namespace(
        test_candidate=TestCandidate,
    )

    assert discover_tests(namespace) == []


def test_discover_empty_namespace():
    namespace = make_namespace()

    assert discover_tests(namespace) == []


def test_discover_mixed_namespace():
    local = make_test_function("test_local")

    imported = make_test_function(
        name="test_imported",
        module="another_module",
    )

    helper = make_test_function("make_record")

    namespace = make_namespace(
        test_local=local,
        test_imported=imported,
        make_record=helper,
        test_number=100,
    )

    assert discover_tests(namespace) == [local]

def test_discover_preserves_namespace_order():
    first = make_test_function("test_z")
    second = make_test_function("test_a")
    third = make_test_function("test_m")

    namespace = make_namespace(
        test_z=first,
        test_a=second,
        test_m=third,
    )

    assert discover_tests(namespace) == [
        first,
        second,
        third,
    ]


def test_discover_does_not_mutate_namespace():
    function = make_test_function()

    namespace = make_namespace(
        test_example=function,
        helper_value=100,
    )

    original = namespace.copy()

    discover_tests(namespace)

    assert namespace == original


def test_discover_returns_independent_lists():
    function = make_test_function()

    namespace = make_namespace(
        test_example=function,
    )

    first = discover_tests(namespace)
    second = discover_tests(namespace)

    assert first == second
    assert first is not second

    first.clear()

    assert second == [function]

def test_runner_executes_single_function():
    executed = []

    function = make_test_function(
        action=lambda: executed.append("executed"),
    )

    namespace = make_namespace(
        test_example=function,
    )

    capture_runner_output(namespace)

    assert executed == ["executed"]


def test_runner_executes_all_functions_in_order():
    executed = []

    first = make_test_function(
        name="test_first",
        action=lambda: executed.append("first"),
    )

    second = make_test_function(
        name="test_second",
        action=lambda: executed.append("second"),
    )

    third = make_test_function(
        name="test_third",
        action=lambda: executed.append("third"),
    )

    namespace = make_namespace(
        test_first=first,
        test_second=second,
        test_third=third,
    )

    capture_runner_output(namespace)

    assert executed == [
        "first",
        "second",
        "third",
    ]


def test_runner_does_not_execute_imported_functions():
    executed = []

    local = make_test_function(
        name="test_local",
        action=lambda: executed.append("local"),
    )

    imported = make_test_function(
        name="test_imported",
        module="another_module",
        action=lambda: executed.append("imported"),
    )

    namespace = make_namespace(
        test_local=local,
        test_imported=imported,
    )

    capture_runner_output(namespace)

    assert executed == ["local"]


def test_runner_output_format():
    first = make_test_function("test_first")
    second = make_test_function("test_second")

    namespace = make_namespace(
        test_first=first,
        test_second=second,
    )

    output = capture_runner_output(namespace)

    assert output == (
        "PASS: test_first\n"
        "PASS: test_second\n"
        "\n"
        "All 2 tests passed.\n"
    )

def test_runner_rejects_empty_suite():
    namespace = make_namespace()

    output = StringIO()

    with redirect_stdout(output):
        try:
            run_tests(namespace)
        except RuntimeError as error:
            assert str(error) == (
                "No test functions discovered"
            )
        else:
            raise AssertionError(
                "Expected RuntimeError"
            )

    assert output.getvalue() == ""


def test_runner_propagates_assertion_failure():
    def fail():
        raise AssertionError("Simulated test failure")

    function = make_test_function(
        name="test_failure",
        action=fail,
    )

    namespace = make_namespace(
        test_failure=function,
    )

    output = StringIO()

    with redirect_stdout(output):
        try:
            run_tests(namespace)
        except AssertionError as error:
            assert str(error) == (
                "Simulated test failure"
            )
        else:
            raise AssertionError(
                "Runner suppressed test failure"
            )

    assert "PASS:" not in output.getvalue()
    assert "All " not in output.getvalue()


def test_runner_stops_after_failure():
    executed = []

    def fail():
        executed.append("failure")
        raise ValueError("Simulated execution error")

    first = make_test_function(
        name="test_first",
        action=lambda: executed.append("first"),
    )

    failure = make_test_function(
        name="test_failure",
        action=fail,
    )

    last = make_test_function(
        name="test_last",
        action=lambda: executed.append("last"),
    )

    namespace = make_namespace(
        test_first=first,
        test_failure=failure,
        test_last=last,
    )

    output = StringIO()

    with redirect_stdout(output):
        try:
            run_tests(namespace)
        except ValueError as error:
            assert str(error) == (
                "Simulated execution error"
            )
        else:
            raise AssertionError(
                "Expected ValueError"
            )

    assert executed == [
        "first",
        "failure",
    ]

    assert output.getvalue() == (
        "PASS: test_first\n"
    )

if __name__ == "__main__":
    tests = [
        test_discover_single_local_function,
        test_discover_multiple_local_functions,
        test_discover_excludes_helper_functions,
        test_discover_excludes_imported_functions,
        test_discover_excludes_non_function_values,
        test_discover_excludes_classes,
        test_discover_empty_namespace,
        test_discover_mixed_namespace,
        test_discover_preserves_namespace_order,
        test_discover_does_not_mutate_namespace,
        test_discover_returns_independent_lists,
        test_runner_executes_single_function,
        test_runner_executes_all_functions_in_order,
        test_runner_does_not_execute_imported_functions,
        test_runner_output_format,
        test_runner_rejects_empty_suite,
        test_runner_propagates_assertion_failure,
        test_runner_stops_after_failure,
    ]

    assert len(tests) == 18

    for test in tests:
        test()
        print(f"PASS: {test.__name__}")

    print(f"\nAll {len(tests)} tests passed.")