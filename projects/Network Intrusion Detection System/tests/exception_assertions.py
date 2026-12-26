def assert_raises(
    expected_exception,
    function,
    *args,
    **kwargs,
):
    if not isinstance(expected_exception, type) or not issubclass(expected_exception, Exception):
        raise TypeError("expected_exception must be an Exception subclass")
    if not callable(function):
        raise TypeError("function must be callable")
    try:
        function(*args, **kwargs)
    except expected_exception as e:
        return e
    except Exception as e:
        raise AssertionError(f"Expected {expected_exception.__name__}, received {type(e).__name__}") from e
    else:
        raise AssertionError(f"Expected {expected_exception.__name__}")