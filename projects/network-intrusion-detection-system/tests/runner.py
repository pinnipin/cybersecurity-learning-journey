import inspect

def discover_tests(namespace: dict) -> list:
    module_name = namespace["__name__"]

    tests = []

    for name, obj in namespace.items():
        if not name.startswith("test_"):
            continue

        if not inspect.isfunction(obj):
            continue

        if obj.__module__ != module_name:
            continue

        tests.append(obj)

    return tests


def run_tests(namespace: dict) -> None:
    tests = discover_tests(namespace)

    if not tests:
        raise RuntimeError("No test functions discovered")

    for test in tests:
        test()
        print(f"PASS: {test.__name__}")

    print(f"\nAll {len(tests)} tests passed.")