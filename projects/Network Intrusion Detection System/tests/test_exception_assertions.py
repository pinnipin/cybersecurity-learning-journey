from tests.exception_assertions import assert_raises
from tests.runner import run_tests


class CustomValueError(ValueError):
    pass


class CallableObject:
    def __init__(self, exception):
        self.exception = exception
        self.calls = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        raise self.exception


def raise_exception(exception):
    raise exception


def successful_operation(*args, **kwargs):
    return 10


def verify_failure(
    expected_failure,
    expected_message,
    function,
    *args,
    **kwargs,
):
    try:
        function(*args, **kwargs)
    except expected_failure as exc:
        assert type(exc) is expected_failure
        assert str(exc) == expected_message
        return exc

    raise AssertionError(
        f"Expected test failure: {expected_failure.__name__}"
    )

def test_reject_exception_instance():
    verify_failure(
        TypeError,
        "expected_exception must be an Exception subclass",
        assert_raises,
        ValueError("Invalid"),
        successful_operation,
    )


def test_reject_exception_name_string():
    verify_failure(
        TypeError,
        "expected_exception must be an Exception subclass",
        assert_raises,
        "ValueError",
        successful_operation,
    )


def test_reject_none_exception_type():
    verify_failure(
        TypeError,
        "expected_exception must be an Exception subclass",
        assert_raises,
        None,
        successful_operation,
    )


def test_reject_non_exception_class():
    verify_failure(
        TypeError,
        "expected_exception must be an Exception subclass",
        assert_raises,
        int,
        successful_operation,
    )


def test_reject_exception_type_tuple():
    verify_failure(
        TypeError,
        "expected_exception must be an Exception subclass",
        assert_raises,
        (ValueError, TypeError),
        successful_operation,
    )


def test_reject_unsupported_base_exception_classes():
    unsupported_classes = (
        BaseException,
        KeyboardInterrupt,
        SystemExit,
        GeneratorExit,
    )

    for exception_class in unsupported_classes:
        verify_failure(
            TypeError,
            "expected_exception must be an Exception subclass",
            assert_raises,
            exception_class,
            successful_operation,
        )


def test_invalid_exception_type_prevents_invocation():
    calls = []

    def target():
        calls.append("executed")
        raise ValueError("Target failure")

    verify_failure(
        TypeError,
        "expected_exception must be an Exception subclass",
        assert_raises,
        "ValueError",
        target,
    )

    assert calls == []

def test_reject_non_callable_integer():
    verify_failure(
        TypeError,
        "function must be callable",
        assert_raises,
        ValueError,
        123,
    )


def test_reject_non_callable_none():
    verify_failure(
        TypeError,
        "function must be callable",
        assert_raises,
        ValueError,
        None,
    )


def test_invalid_callable_cannot_satisfy_expected_type_error():
    verify_failure(
        TypeError,
        "function must be callable",
        assert_raises,
        TypeError,
        123,
    )

def test_accept_expected_exception_type():
    result = assert_raises(
        ValueError,
        raise_exception,
        ValueError("Invalid value"),
    )

    assert type(result) is ValueError
    assert str(result) == "Invalid value"


def test_accept_expected_exception_subclass():
    original = CustomValueError("Custom failure")

    result = assert_raises(
        ValueError,
        raise_exception,
        original,
    )

    assert type(result) is CustomValueError
    assert result is original


def test_accept_exception_base_class():
    original = RuntimeError("Runtime failure")

    result = assert_raises(
        Exception,
        raise_exception,
        original,
    )

    assert result is original


def test_return_original_exception_identity():
    original = TypeError("Original exception")

    result = assert_raises(
        TypeError,
        raise_exception,
        original,
    )

    assert result is original


def test_preserve_exception_attributes():
    original = ValueError("Invalid configuration", 42)
    original.error_code = "INVALID_CONFIG"

    result = assert_raises(
        ValueError,
        raise_exception,
        original,
    )

    assert result is original
    assert result.args == ("Invalid configuration", 42)
    assert result.error_code == "INVALID_CONFIG"

def test_forward_positional_arguments():
    received = []
    original = ValueError("Expected failure")

    def target(first, second, third):
        received.append((first, second, third))
        raise original

    result = assert_raises(
        ValueError,
        target,
        10,
        "example",
        None,
    )

    assert received == [(10, "example", None)]
    assert result is original


def test_forward_keyword_arguments():
    received = []
    original = ValueError("Expected failure")

    def target(*, threshold, window):
        received.append((threshold, window))
        raise original

    result = assert_raises(
        ValueError,
        target,
        threshold=5,
        window=10,
    )

    assert received == [(5, 10)]
    assert result is original


def test_forward_mixed_arguments():
    received = []
    original = RuntimeError("Expected failure")

    def target(first, second, *, enabled):
        received.append((first, second, enabled))
        raise original

    result = assert_raises(
        RuntimeError,
        target,
        10,
        20,
        enabled=True,
    )

    assert received == [(10, 20, True)]
    assert result is original


def test_callable_object_compatibility():
    original = ValueError("Callable object failure")
    target = CallableObject(original)

    result = assert_raises(
        ValueError,
        target,
        1,
        2,
        enabled=True,
    )

    assert result is original
    assert target.calls == [
        ((1, 2), {"enabled": True})
    ]


def test_constructor_compatibility():
    calls = []
    original = ValueError("Constructor failure")

    class Example:
        def __init__(self, threshold):
            calls.append(threshold)
            raise original

    result = assert_raises(
        ValueError,
        Example,
        0,
    )

    assert result is original
    assert calls == [0]

def test_normal_completion_fails_assertion():
    calls = []

    def target():
        calls.append("executed")
        return 10

    failure = verify_failure(
        AssertionError,
        "Expected ValueError",
        assert_raises,
        ValueError,
        target,
    )

    assert calls == ["executed"]
    assert failure.__cause__ is None


def test_missing_assertion_error_cannot_catch_itself():
    verify_failure(
        AssertionError,
        "Expected AssertionError",
        assert_raises,
        AssertionError,
        successful_operation,
    )


def test_missing_base_exception_cannot_catch_itself():
    verify_failure(
        AssertionError,
        "Expected Exception",
        assert_raises,
        Exception,
        successful_operation,
    )

def test_unexpected_exception_diagnostics():
    original = TypeError("Unexpected argument failure")

    failure = verify_failure(
        AssertionError,
        "Expected ValueError, received TypeError",
        assert_raises,
        ValueError,
        raise_exception,
        original,
    )

    assert failure.__cause__ is original


def test_unexpected_exception_preserves_explicit_cause():
    original = AttributeError("Missing attribute")
    calls = []

    def target():
        calls.append("executed")
        raise original

    failure = verify_failure(
        AssertionError,
        "Expected RuntimeError, received AttributeError",
        assert_raises,
        RuntimeError,
        target,
    )

    assert failure.__cause__ is original
    assert failure.__suppress_context__ is True
    assert calls == ["executed"]


def test_unexpected_assertion_error_is_rejected():
    original = AssertionError("Internal assertion failed")

    failure = verify_failure(
        AssertionError,
        "Expected ValueError, received AssertionError",
        assert_raises,
        ValueError,
        raise_exception,
        original,
    )

    assert failure is not original
    assert failure.__cause__ is original

def test_keyboard_interrupt_propagates_unchanged():
    original = KeyboardInterrupt("Simulated interruption")

    try:
        assert_raises(
            ValueError,
            raise_exception,
            original,
        )
    except KeyboardInterrupt as exc:
        assert exc is original
    else:
        raise AssertionError(
            "KeyboardInterrupt did not propagate"
        )


def test_system_exit_propagates_unchanged():
    original = SystemExit(7)

    try:
        assert_raises(
            ValueError,
            raise_exception,
            original,
        )
    except SystemExit as exc:
        assert exc is original
        assert exc.code == 7
    else:
        raise AssertionError(
            "SystemExit did not propagate"
        )


def test_generator_exit_propagates_unchanged():
    original = GeneratorExit("Simulated generator closure")

    try:
        assert_raises(
            ValueError,
            raise_exception,
            original,
        )
    except GeneratorExit as exc:
        assert exc is original
    else:
        raise AssertionError(
            "GeneratorExit did not propagate"
        )

def test_repeated_invocations_are_independent():
    first = ValueError("First exception")
    second = TypeError("Second exception")
    third = RuntimeError("Third exception")

    first_result = assert_raises(
        ValueError,
        raise_exception,
        first,
    )

    verify_failure(
        AssertionError,
        "Expected ValueError",
        assert_raises,
        ValueError,
        successful_operation,
    )

    second_result = assert_raises(
        TypeError,
        raise_exception,
        second,
    )

    verify_failure(
        AssertionError,
        "Expected ValueError, received RuntimeError",
        assert_raises,
        ValueError,
        raise_exception,
        third,
    )

    third_result = assert_raises(
        RuntimeError,
        raise_exception,
        third,
    )

    assert first_result is first
    assert second_result is second
    assert third_result is third

    assert str(first_result) == "First exception"
    assert str(second_result) == "Second exception"
    assert str(third_result) == "Third exception"

if __name__ == "__main__":
    run_tests(globals())