
from tests.report_assertions import (
    REPORT_SECTION_HEADINGS,
    get_section,
    assert_field,
    assert_evidence
)
from tests.runner import run_tests


EXPECTED_SECTION_HEADINGS = {
    "INGESTION SUMMARY",
    "RECORD CATEGORISATION",
    "DATA QUALITY ISSUES",
    "DETECTION ELIGIBILITY",
    "DETECTION EXECUTION",
    "RULE COVERAGE",
    "ALERT SUMMARY",
    "ALERTS BY RULE",
    "AFFECTED RECORDS",
    "INDIVIDUAL ALERTS",
    "RULE EXECUTION FAILURES",
}


def make_sample_report() -> str:
    return "\n".join([
        "DETECTION EXECUTION",
        "Execution status: COMPLETED",
        "Eligible records: 35",
        "",
        "RULE COVERAGE",
        "Supported rules: 3",
        "Enabled rules: 2",
        "Disabled rules: 1",
        "",
        "ALERT SUMMARY",
        "Total alerts: 2",
        "MEDIUM: 1",
        "LOW: 1",
        "",
        "RULE EXECUTION FAILURES",
        "No rule execution failures",
    ])


def assert_section_extraction_fails(
    report: str,
    heading: str,
    next_heading: str | None,
    expected_message: str,
) -> None:
    try:
        get_section(report, heading, next_heading)
    except AssertionError as exc:
        assert expected_message in str(exc), (
            f"Expected diagnostic containing "
            f"{expected_message!r}, received {str(exc)!r}"
        )
    else:
        raise AssertionError(
            "Expected get_section to raise AssertionError"
        )


def assert_field_verification_fails(
    section: str,
    label: str | None,
    expected: str | int | float,
    expected_message: str,
) -> None:
    try:
        assert_field(section, label, expected)
    except AssertionError as exc:
        assert expected_message in str(exc), (
            f"Expected diagnostic containing "
            f"{expected_message!r}, "
            f"received {str(exc)!r}"
        )
    else:
        raise AssertionError(
            "Expected assert_field to raise AssertionError"
        )

def assert_evidence_verification_fails(
    alert_block: str,
    expected_record_ids: list[str],
    expected_message_fragment: str,
) -> None:
    try:
        assert_evidence(
            alert_block,
            expected_record_ids,
        )
    except AssertionError as exc:
        assert expected_message_fragment in str(exc), (
            f"Expected diagnostic fragment "
            f"{expected_message_fragment!r}, "
            f"received {str(exc)!r}"
        )
    else:
        raise AssertionError(
            "Expected evidence verification to fail"
        )

def test_heading_reference_is_frozenset():
    assert type(REPORT_SECTION_HEADINGS) is frozenset


def test_heading_reference_count():
    assert len(REPORT_SECTION_HEADINGS) == 11


def test_heading_reference_exact_membership():
    assert REPORT_SECTION_HEADINGS == EXPECTED_SECTION_HEADINGS


def test_heading_reference_contains_normalised_strings():
    for heading in REPORT_SECTION_HEADINGS:
        assert type(heading) is str
        assert heading
        assert heading == heading.strip()
        assert heading == heading.upper()


def test_explicit_extract_first_section():
    report = make_sample_report()

    section = get_section(
        report,
        "DETECTION EXECUTION",
        "RULE COVERAGE",
    )

    assert section == (
        "Execution status: COMPLETED\n"
        "Eligible records: 35"
    )


def test_explicit_extract_middle_section():
    report = make_sample_report()

    section = get_section(
        report,
        "RULE COVERAGE",
        "ALERT SUMMARY",
    )

    assert section == (
        "Supported rules: 3\n"
        "Enabled rules: 2\n"
        "Disabled rules: 1"
    )


def test_explicit_extract_section_before_final_section():
    report = make_sample_report()

    section = get_section(
        report,
        "ALERT SUMMARY",
        "RULE EXECUTION FAILURES",
    )

    assert section == (
        "Total alerts: 2\n"
        "MEDIUM: 1\n"
        "LOW: 1"
    )


def test_explicit_excludes_boundary_headings():
    report = make_sample_report()

    section = get_section(
        report,
        "RULE COVERAGE",
        "ALERT SUMMARY",
    )

    assert "RULE COVERAGE" not in section.splitlines()
    assert "ALERT SUMMARY" not in section.splitlines()


def test_explicit_recognises_indented_headings():
    report = (
        "    RULE COVERAGE    \n"
        "Supported rules: 3\n"
        "\tALERT SUMMARY\t"
    )

    section = get_section(
        report,
        "RULE COVERAGE",
        "ALERT SUMMARY",
    )

    assert section == "Supported rules: 3"


def test_explicit_removes_surrounding_whitespace():
    report = (
        "RULE COVERAGE\n"
        "\n"
        "   Supported rules: 3   \n"
        "\n"
        "ALERT SUMMARY"
    )

    section = get_section(
        report,
        "RULE COVERAGE",
        "ALERT SUMMARY",
    )

    assert section == "Supported rules: 3"


def test_explicit_preserves_internal_formatting():
    report = (
        "RULE COVERAGE\n"
        "Supported rules:       3\n"
        "    Enabled rules:     2\n"
        "\n"
        "    Disabled rules:    1\n"
        "ALERT SUMMARY"
    )

    section = get_section(
        report,
        "RULE COVERAGE",
        "ALERT SUMMARY",
    )

    assert section == (
        "Supported rules:       3\n"
        "    Enabled rules:     2\n"
        "\n"
        "    Disabled rules:    1"
    )


def test_explicit_supports_crlf_line_endings():
    report = (
        "RULE COVERAGE\r\n"
        "Supported rules: 3\r\n"
        "Enabled rules: 2\r\n"
        "ALERT SUMMARY\r\n"
    )

    section = get_section(
        report,
        "RULE COVERAGE",
        "ALERT SUMMARY",
    )

    assert section == (
        "Supported rules: 3\n"
        "Enabled rules: 2"
    )


def test_explicit_rejects_missing_starting_heading():
    report = make_sample_report()

    assert_section_extraction_fails(
        report,
        "INGESTION SUMMARY",
        "RULE COVERAGE",
        "INGESTION SUMMARY",
    )


def test_explicit_rejects_duplicate_starting_heading():
    report = (
        "RULE COVERAGE\n"
        "Supported rules: 3\n"
        "RULE COVERAGE\n"
        "Supported rules: 4\n"
        "ALERT SUMMARY"
    )

    assert_section_extraction_fails(
        report,
        "RULE COVERAGE",
        "ALERT SUMMARY",
        "RULE COVERAGE",
    )


def test_explicit_rejects_missing_ending_heading():
    report = make_sample_report()

    assert_section_extraction_fails(
        report,
        "RULE COVERAGE",
        "AFFECTED RECORDS",
        "AFFECTED RECORDS",
    )


def test_explicit_rejects_duplicate_ending_heading():
    report = (
        "RULE COVERAGE\n"
        "Supported rules: 3\n"
        "ALERT SUMMARY\n"
        "Total alerts: 2\n"
        "ALERT SUMMARY"
    )

    assert_section_extraction_fails(
        report,
        "RULE COVERAGE",
        "ALERT SUMMARY",
        "ALERT SUMMARY",
    )


def test_explicit_rejects_reversed_boundaries():
    report = make_sample_report()

    assert_section_extraction_fails(
        report,
        "ALERT SUMMARY",
        "RULE COVERAGE",
        "Incorrect section order",
    )


def test_explicit_rejects_identical_boundaries():
    report = make_sample_report()

    assert_section_extraction_fails(
        report,
        "RULE COVERAGE",
        "RULE COVERAGE",
        "identical",
    )


def test_explicit_adjacent_headings_return_empty_section():
    report = (
        "RULE COVERAGE\n"
        "ALERT SUMMARY\n"
        "Total alerts: 2"
    )

    section = get_section(
        report,
        "RULE COVERAGE",
        "ALERT SUMMARY",
    )

    assert section == ""


def test_explicit_preserves_intermediate_sections():
    report = make_sample_report()

    section = get_section(
        report,
        "DETECTION EXECUTION",
        "ALERT SUMMARY",
    )

    assert section == (
        "Execution status: COMPLETED\n"
        "Eligible records: 35\n"
        "\n"
        "RULE COVERAGE\n"
        "Supported rules: 3\n"
        "Enabled rules: 2\n"
        "Disabled rules: 1"
    )


def test_automatic_extract_first_section():
    report = make_sample_report()

    section = get_section(report, "DETECTION EXECUTION")

    assert section == (
        "Execution status: COMPLETED\n"
        "Eligible records: 35"
    )


def test_automatic_extract_middle_section():
    report = make_sample_report()

    section = get_section(report, "RULE COVERAGE")

    assert section == (
        "Supported rules: 3\n"
        "Enabled rules: 2\n"
        "Disabled rules: 1"
    )


def test_automatic_extract_section_before_final_section():
    report = make_sample_report()

    section = get_section(report, "ALERT SUMMARY")

    assert section == (
        "Total alerts: 2\n"
        "MEDIUM: 1\n"
        "LOW: 1"
    )


def test_automatic_extract_final_section():
    report = make_sample_report()

    section = get_section(
        report,
        "RULE EXECUTION FAILURES",
    )

    assert section == "No rule execution failures"


def test_automatic_preserves_single_content_line():
    report = (
        "RULE COVERAGE\n"
        "Supported rules: 3\n"
        "ALERT SUMMARY"
    )

    section = get_section(report, "RULE COVERAGE")

    assert section == "Supported rules: 3"


def test_automatic_preserves_last_content_line():
    report = (
        "RULE COVERAGE\n"
        "Supported rules: 3\n"
        "Enabled rules: 2\n"
        "ALERT SUMMARY"
    )

    section = get_section(report, "RULE COVERAGE")

    assert section.splitlines() == [
        "Supported rules: 3",
        "Enabled rules: 2",
    ]


def test_automatic_excludes_next_heading():
    report = make_sample_report()

    section = get_section(report, "RULE COVERAGE")

    assert "ALERT SUMMARY" not in section.splitlines()
    assert "Total alerts: 2" not in section.splitlines()


def test_automatic_adjacent_headings_return_empty_section():
    report = (
        "RULE COVERAGE\n"
        "ALERT SUMMARY\n"
        "Total alerts: 2"
    )

    section = get_section(report, "RULE COVERAGE")

    assert section == ""


def test_automatic_empty_final_section():
    report = (
        "ALERT SUMMARY\n"
        "Total alerts: 2\n"
        "RULE EXECUTION FAILURES"
    )

    section = get_section(
        report,
        "RULE EXECUTION FAILURES",
    )

    assert section == ""


def test_automatic_whitespace_only_section():
    report = (
        "RULE COVERAGE\n"
        "    \n"
        "\t\n"
        "\n"
        "ALERT SUMMARY"
    )

    section = get_section(report, "RULE COVERAGE")

    assert section == ""


def test_automatic_recognises_indented_boundary():
    report = (
        "RULE COVERAGE\n"
        "Supported rules: 3\n"
        "    ALERT SUMMARY    \n"
        "Total alerts: 2"
    )

    section = get_section(report, "RULE COVERAGE")

    assert section == "Supported rules: 3"


def test_automatic_ignores_embedded_heading_text():
    report = (
        "RULE COVERAGE\n"
        "Previous ALERT SUMMARY unavailable\n"
        "Supported rules: 3\n"
        "ALERT SUMMARY"
    )

    section = get_section(report, "RULE COVERAGE")

    assert section == (
        "Previous ALERT SUMMARY unavailable\n"
        "Supported rules: 3"
    )


def test_automatic_ignores_heading_prefix_collision():
    report = (
        "RULE COVERAGE\n"
        "ALERT SUMMARY EXTENDED\n"
        "Supported rules: 3\n"
        "ALERT SUMMARY"
    )

    section = get_section(report, "RULE COVERAGE")

    assert section == (
        "ALERT SUMMARY EXTENDED\n"
        "Supported rules: 3"
    )


def test_automatic_ignores_unrecognised_headings():
    report = (
        "RULE COVERAGE\n"
        "CUSTOM SECTION\n"
        "Alert Summary\n"
        "Supported rules: 3\n"
        "ALERT SUMMARY"
    )

    section = get_section(report, "RULE COVERAGE")

    assert section == (
        "CUSTOM SECTION\n"
        "Alert Summary\n"
        "Supported rules: 3"
    )


def test_automatic_rejects_missing_starting_heading():
    report = make_sample_report()

    assert_section_extraction_fails(
        report,
        "INGESTION SUMMARY",
        None,
        "INGESTION SUMMARY",
    )


def test_automatic_rejects_duplicate_starting_heading():
    report = (
        "RULE COVERAGE\n"
        "Supported rules: 3\n"
        "ALERT SUMMARY\n"
        "Total alerts: 2\n"
        "RULE COVERAGE\n"
        "Supported rules: 4"
    )

    assert_section_extraction_fails(
        report,
        "RULE COVERAGE",
        None,
        "RULE COVERAGE",
    )


def test_automatic_rejects_empty_report():
    assert_section_extraction_fails(
        "",
        "RULE COVERAGE",
        None,
        "RULE COVERAGE",
    )


def test_automatic_rejects_embedded_starting_heading():
    report = (
        "Previous RULE COVERAGE unavailable\n"
        "Supported rules: 3\n"
        "ALERT SUMMARY"
    )

    assert_section_extraction_fails(
        report,
        "RULE COVERAGE",
        None,
        "RULE COVERAGE",
    )


def test_automatic_and_explicit_extraction_agree():
    report = make_sample_report()

    section_pairs = [
        (
            "DETECTION EXECUTION",
            "RULE COVERAGE",
        ),
        (
            "RULE COVERAGE",
            "ALERT SUMMARY",
        ),
        (
            "ALERT SUMMARY",
            "RULE EXECUTION FAILURES",
        ),
    ]

    for heading, next_heading in section_pairs:
        automatic = get_section(report, heading)

        explicit = get_section(
            report,
            heading,
            next_heading,
        )

        assert automatic == explicit, (
            f"Extraction modes disagree for {heading}"
        )


def test_automatic_extraction_is_repeatable():
    report = make_sample_report()

    expected_coverage = (
        "Supported rules: 3\n"
        "Enabled rules: 2\n"
        "Disabled rules: 1"
    )

    first = get_section(report, "RULE COVERAGE")

    intermediate = get_section(report, "ALERT SUMMARY")

    second = get_section(report, "RULE COVERAGE")

    assert first == expected_coverage
    assert second == expected_coverage

    assert intermediate == (
        "Total alerts: 2\n"
        "MEDIUM: 1\n"
        "LOW: 1"
    )


def test_field_explicit_colon_standard():
    section = "Total alerts: 2"

    assert_field(section, "Total alerts:", "2")


def test_field_explicit_colon_without_spacing():
    section = "Total alerts:2"

    assert_field(section, "Total alerts:", "2")


def test_field_explicit_colon_with_alignment():
    section = "Total alerts:          2"

    assert_field(section, "Total alerts:", "2")


def test_field_explicit_colon_among_unrelated_lines():
    section = (
        "ALERT SUMMARY\n"
        "\n"
        "Total alerts: 2\n"
        "MEDIUM: 1\n"
        "LOW: 1\n"
        "Additional report information"
    )

    assert_field(section, "Total alerts:", "2")


def test_field_implicit_colon_standard():
    section = "Total alerts: 2"

    assert_field(section, "Total alerts", "2")


def test_field_implicit_colon_without_spacing():
    section = "Total alerts:2"

    assert_field(section, "Total alerts", "2")


def test_field_implicit_colon_with_alignment():
    section = "Total alerts:          2"

    assert_field(section, "Total alerts", "2")


def test_field_single_space_delimiter():
    section = "UNUSUAL_DST_PORT 1"

    assert_field(section, "UNUSUAL_DST_PORT", "1")


def test_field_multiple_space_delimiter():
    section = "HIGH_CONNECTION_FREQUENCY     1"

    assert_field(
        section,
        "HIGH_CONNECTION_FREQUENCY",
        "1",
    )


def test_field_tab_delimiter():
    section = "DESTINATION_DIVERSITY\t0"

    assert_field(
        section,
        "DESTINATION_DIVERSITY",
        "0",
    )


def test_field_mixed_whitespace_delimiter():
    section = "DESTINATION_DIVERSITY \t  \t 2"

    assert_field(
        section,
        "DESTINATION_DIVERSITY",
        "2",
    )


def test_field_normalises_surrounding_label_spaces():
    section = "Total alerts: 2"

    assert_field(
        section,
        "   Total alerts:   ",
        "2",
    )


def test_field_normalises_label_tabs():
    section = "UNUSUAL_DST_PORT    1"

    assert_field(
        section,
        "\tUNUSUAL_DST_PORT\t",
        "1",
    )


def test_field_normalises_indented_report_line():
    section = "    Total alerts: 2"

    assert_field(section, "Total alerts:", "2")


def test_field_normalises_trailing_value_whitespace():
    section = "Total alerts:    2    \t"

    assert_field(section, "Total alerts:", "2")


def test_field_ignores_extended_identifier():
    section = (
        "RULE_A_EXTENDED    2\n"
        "RULE_A             1"
    )

    assert_field(section, "RULE_A", "1")


def test_field_ignores_longer_identifier_prefix():
    section = (
        "RULE_AB    3\n"
        "RULE_A     1\n"
        "RULE_ABC   4"
    )

    assert_field(section, "RULE_A", "1")


def test_field_ignores_bare_label_without_delimiter():
    section = (
        "RULE_A\n"
        "RULE_A    1"
    )

    assert_field(section, "RULE_A", "1")


def test_field_explicit_colon_empty_value():
    section = "Message:"

    assert_field(section, "Message:", "")


def test_field_implicit_colon_empty_value():
    section = "Message:"

    assert_field(section, "Message", "")


def test_field_preserves_timestamp_with_multiple_colons():
    section = "First seen: 2026-01-01 12:00:00 UTC"

    assert_field(
        section,
        "First seen:",
        "2026-01-01 12:00:00 UTC",
    )


def test_field_preserves_complex_value():
    section = (
        "Message: High destination diversity  "
        "detected from source: 192.168.1.10"
    )

    assert_field(
        section,
        "Message:",
        "High destination diversity  "
        "detected from source: 192.168.1.10",
    )


def test_field_accepts_integer_expected_value():
    section = "Total alerts: 2"

    assert_field(section, "Total alerts:", 2)


def test_field_accepts_zero_integer_expected_value():
    section = "Failed rules: 0"

    assert_field(section, "Failed rules:", 0)


def test_field_accepts_float_expected_value():
    section = "Duration: 1.5"

    assert_field(section, "Duration:", 1.5)


def test_field_accepts_zero_float_expected_value():
    section = "Duration: 0.0"

    assert_field(section, "Duration:", 0.0)


def test_field_accepts_formatted_percentage_string():
    section = "Affected percentage: 17.14%"

    assert_field(
        section,
        "Affected percentage:",
        "17.14%",
    )


def test_field_rejects_incorrect_integer_value():
    assert_field_verification_fails(
        "Total alerts: 3",
        "Total alerts:",
        2,
        "Expected value",
    )


def test_field_rejects_partial_value_match():
    assert_field_verification_fails(
        "Total alerts: 20",
        "Total alerts:",
        2,
        "Expected value",
    )


def test_field_rejects_different_decimal_formatting():
    assert_field_verification_fails(
        "Duration: 2.00",
        "Duration:",
        2.0,
        "Expected value",
    )


def test_field_rejects_unexpected_leading_zero():
    assert_field_verification_fails(
        "Total alerts: 02",
        "Total alerts:",
        2,
        "Expected value",
    )


def test_field_comparison_is_case_sensitive():
    assert_field_verification_fails(
        "Execution status: COMPLETED",
        "Execution status:",
        "completed",
        "Expected value",
    )


def test_field_rejects_missing_field():
    section = (
        "Total alerts: 2\n"
        "MEDIUM: 1\n"
        "LOW: 1"
    )

    assert_field_verification_fails(
        section,
        "CRITICAL:",
        0,
        "not found",
    )


def test_field_rejects_empty_section():
    assert_field_verification_fails(
        "",
        "Total alerts:",
        0,
        "not found",
    )


def test_field_rejects_bare_label_as_empty_value():
    assert_field_verification_fails(
        "Message",
        "Message",
        "",
        "not found",
    )


def test_field_rejects_missing_explicit_colon():
    assert_field_verification_fails(
        "Total alerts    2",
        "Total alerts:",
        2,
        "not found",
    )


def test_field_rejects_identifier_prefix_only():
    assert_field_verification_fails(
        "RULE_A_EXTENDED    1",
        "RULE_A",
        1,
        "not found",
    )


def test_field_rejects_duplicate_identical_values():
    section = (
        "Total alerts: 2\n"
        "Total alerts: 2"
    )

    assert_field_verification_fails(
        section,
        "Total alerts:",
        2,
        "appeared more than once",
    )


def test_field_rejects_duplicate_conflicting_values():
    section = (
        "Total alerts: 2\n"
        "Total alerts: 5"
    )

    assert_field_verification_fails(
        section,
        "Total alerts:",
        2,
        "appeared more than once",
    )


def test_field_rejects_duplicate_whitespace_fields():
    section = (
        "RULE_A    1\n"
        "RULE_A    1"
    )

    assert_field_verification_fails(
        section,
        "RULE_A",
        1,
        "appeared more than once",
    )


def test_field_rejects_duplicate_mixed_delimiters():
    section = (
        "RULE_A: 1\n"
        "RULE_A    1"
    )

    assert_field_verification_fails(
        section,
        "RULE_A",
        1,
        "appeared more than once",
    )


def test_field_rejects_duplicates_after_normalisation():
    section = (
        "Total alerts: 2\n"
        "\tTotal alerts: 2    "
    )

    assert_field_verification_fails(
        section,
        "Total alerts:",
        2,
        "appeared more than once",
    )


def test_field_rejects_none_label():
    assert_field_verification_fails(
        "Total alerts: 2",
        None,
        2,
        "None supplied as label",
    )


def test_field_rejects_empty_label():
    assert_field_verification_fails(
        "Total alerts: 2",
        "",
        2,
        "Empty label",
    )


def test_field_rejects_whitespace_only_label():
    assert_field_verification_fails(
        "Total alerts: 2",
        "  \t  ",
        2,
        "Empty label",
    )


def test_field_rejects_colon_only_label():
    assert_field_verification_fails(
        "Total alerts: 2",
        "  :  ",
        2,
        "Empty label",
    )


def test_field_mismatch_diagnostic_identifies_values():
    try:
        assert_field(
            "Total alerts: 5",
            "Total alerts:",
            2,
        )
    except AssertionError as exc:
        message = str(exc)

        assert "Total alerts:" in message
        assert "Expected value 2" in message
        assert "5 found instead" in message
    else:
        raise AssertionError(
            "Expected a value mismatch assertion"
        )


def test_field_duplicate_diagnostic_identifies_field():
    section = (
        "RULE_A    1\n"
        "RULE_A    2"
    )

    try:
        assert_field(section, "RULE_A", 1)
    except AssertionError as exc:
        message = str(exc)

        assert "RULE_A" in message
        assert "appeared more than once" in message
    else:
        raise AssertionError(
            "Expected a duplicate field assertion"
        )

def test_evidence_single_record():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence(block, ["TEST:1"])


def test_evidence_multiple_records():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:2\n"
        "TEST:3\n"
        "Severity: MEDIUM"
    )

    assert_evidence(
        block,
        ["TEST:1", "TEST:2", "TEST:3"],
    )


def test_evidence_complete_alert_block():
    block = (
        "Alert ID: ALERT-0001\n"
        "Rule ID: DESTINATION_DIVERSITY\n"
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:2\n"
        "Severity: MEDIUM\n"
        "First seen: 2026-01-01 12:00:00 UTC\n"
        "Message: Simulated detection alert"
    )

    assert_evidence(
        block,
        ["TEST:1", "TEST:2"],
    )


def test_evidence_valid_empty_collection():
    block = (
        "Record IDs:\n"
        "Severity: MEDIUM"
    )

    assert_evidence(block, [])


def test_evidence_success_returns_none():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    result = assert_evidence(
        block,
        ["TEST:1"],
    )

    assert result is None

def test_evidence_missing_start_boundary():
    block = (
        "Alert ID: ALERT-0001\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Record IDs line, found 0",
    )


def test_evidence_missing_end_boundary():
    block = (
        "Alert ID: ALERT-0001\n"
        "Record IDs:\n"
        "TEST:1"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Severity line, found 0",
    )


def test_evidence_both_boundaries_missing():
    block = (
        "Alert ID: ALERT-0001\n"
        "Rule ID: RULE_A\n"
        "TEST:1"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Record IDs line, found 0",
    )

def test_evidence_duplicate_start_boundary():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Record IDs:\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2"],
        "Expected 1 Record IDs line, found 2",
    )


def test_evidence_duplicate_end_boundary():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM\n"
        "Severity: HIGH"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Severity line, found 2",
    )


def test_evidence_both_boundaries_duplicated():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM\n"
        "Record IDs:\n"
        "TEST:2\n"
        "Severity: HIGH"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2"],
        "Expected 1 Record IDs line, found 2",
    )

def test_evidence_start_boundary_missing_colon():
    block = (
        "Record IDs\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Record IDs line, found 0",
    )


def test_evidence_start_boundary_inline_value():
    block = (
        "Record IDs: TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Record IDs line, found 0",
    )


def test_evidence_end_boundary_missing_colon():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Severity line, found 0",
    )


def test_evidence_end_boundary_incorrect_prefix():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Previous Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Severity line, found 0",
    )

def test_evidence_reversed_boundaries():
    block = (
        "Severity: MEDIUM\n"
        "TEST:1\n"
        "Record IDs:"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "found before Record IDs line",
    )

def test_evidence_empty_alert_block():
    assert_evidence_verification_fails(
        "",
        [],
        "Alert block supplied is empty",
    )


def test_evidence_whitespace_only_alert_block():
    assert_evidence_verification_fails(
        "  \n\t\n   ",
        [],
        "Alert block supplied is empty",
    )

def test_evidence_indented_start_boundary():
    block = (
        "    Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence(block, ["TEST:1"])


def test_evidence_trailing_start_boundary_whitespace():
    block = (
        "Record IDs:   \t\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence(block, ["TEST:1"])


def test_evidence_indented_end_boundary():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "\t    Severity: MEDIUM"
    )

    assert_evidence(block, ["TEST:1"])


def test_evidence_aligned_end_boundary():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity:              MEDIUM   "
    )

    assert_evidence(block, ["TEST:1"])

def test_evidence_strips_leading_spaces():
    block = (
        "Record IDs:\n"
        "    TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence(block, ["TEST:1"])


def test_evidence_strips_trailing_spaces():
    block = (
        "Record IDs:\n"
        "TEST:1    \n"
        "Severity: MEDIUM"
    )

    assert_evidence(block, ["TEST:1"])


def test_evidence_strips_surrounding_tabs():
    block = (
        "Record IDs:\n"
        "\tTEST:1\t\n"
        "Severity: MEDIUM"
    )

    assert_evidence(block, ["TEST:1"])


def test_evidence_normalises_multiple_records():
    block = (
        "Record IDs:\n"
        "    TEST:1\n"
        "TEST:2   \n"
        "\t TEST:3 \t\n"
        "Severity: MEDIUM"
    )

    assert_evidence(
        block,
        ["TEST:1", "TEST:2", "TEST:3"],
    )

def test_evidence_rejects_leading_blank_line():
    block = (
        "Record IDs:\n"
        "\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Empty row found in record ID list",
    )


def test_evidence_rejects_internal_blank_line():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2"],
        "Empty row found in record ID list",
    )


def test_evidence_rejects_trailing_blank_line():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Empty row found in record ID list",
    )


def test_evidence_rejects_whitespace_only_entry():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "   \t   \n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2"],
        "Empty row found in record ID list",
    )


def test_evidence_rejects_blank_only_collection():
    block = (
        "Record IDs:\n"
        "\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        [],
        "Empty row found in record ID list",
    )

def test_evidence_preserves_internal_spaces():
    block = (
        "Record IDs:\n"
        "TEST:  1\n"
        "Severity: MEDIUM"
    )

    assert_evidence(block, ["TEST:  1"])


def test_evidence_preserves_internal_tabs():
    block = (
        "Record IDs:\n"
        "TEST:\t1\n"
        "Severity: MEDIUM"
    )

    assert_evidence(block, ["TEST:\t1"])


def test_evidence_preserves_multiple_colons():
    block = (
        "Record IDs:\n"
        "SOURCE:SESSION:RECORD:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence(
        block,
        ["SOURCE:SESSION:RECORD:1"],
    )


def test_evidence_rejects_internal_whitespace_mismatch():
    block = (
        "Record IDs:\n"
        "TEST:  1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST: 1"],
        "Expected record IDs",
    )

def test_evidence_supports_crlf_line_endings():
    block = (
        "Record IDs:\r\n"
        "TEST:1\r\n"
        "TEST:2\r\n"
        "Severity: MEDIUM\r\n"
    )

    assert_evidence(
        block,
        ["TEST:1", "TEST:2"],
    )


def test_evidence_supports_cr_line_endings():
    block = (
        "Record IDs:\r"
        "TEST:1\r"
        "TEST:2\r"
        "Severity: MEDIUM\r"
    )

    assert_evidence(
        block,
        ["TEST:1", "TEST:2"],
    )


def test_evidence_supports_mixed_line_endings():
    block = (
        "Record IDs:\r\n"
        "TEST:1\n"
        "TEST:2\r"
        "TEST:3\r\n"
        "Severity: MEDIUM"
    )

    assert_evidence(
        block,
        ["TEST:1", "TEST:2", "TEST:3"],
    )

def test_evidence_rejects_missing_first_record():
    block = (
        "Record IDs:\n"
        "TEST:2\n"
        "TEST:3\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2", "TEST:3"],
        "Expected record IDs",
    )


def test_evidence_rejects_missing_middle_record():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:3\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2", "TEST:3"],
        "Expected record IDs",
    )


def test_evidence_rejects_missing_final_record():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2", "TEST:3"],
        "Expected record IDs",
    )

def test_evidence_rejects_unexpected_first_record():
    block = (
        "Record IDs:\n"
        "TEST:99\n"
        "TEST:1\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2"],
        "Expected record IDs",
    )


def test_evidence_rejects_unexpected_middle_record():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:99\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2"],
        "Expected record IDs",
    )


def test_evidence_rejects_unexpected_final_record():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:2\n"
        "TEST:99\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2"],
        "Expected record IDs",
    )

def test_evidence_rejects_unexpected_duplicate():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:1\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2"],
        "Expected record IDs",
    )


def test_evidence_accepts_expected_duplicates():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:1\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    assert_evidence(
        block,
        ["TEST:1", "TEST:1", "TEST:2"],
    )


def test_evidence_rejects_missing_expected_duplicate():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:1", "TEST:2"],
        "Expected record IDs",
    )


def test_evidence_rejects_incorrect_duplicate_distribution():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:2\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:1", "TEST:2"],
        "Expected record IDs",
    )

def test_evidence_rejects_reversed_record_order():
    block = (
        "Record IDs:\n"
        "TEST:3\n"
        "TEST:2\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2", "TEST:3"],
        "Expected record IDs",
    )


def test_evidence_rejects_adjacent_record_swap():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:3\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:2", "TEST:3"],
        "Expected record IDs",
    )


def test_evidence_rejects_reordered_duplicates():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:2\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1", "TEST:1", "TEST:2"],
        "Expected record IDs",
    )

def test_evidence_rejects_longer_identifier():
    block = (
        "Record IDs:\n"
        "TEST:10\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected record IDs",
    )


def test_evidence_rejects_shorter_identifier():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:10"],
        "Expected record IDs",
    )


def test_evidence_comparison_is_case_sensitive():
    block = (
        "Record IDs:\n"
        "test:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected record IDs",
    )


def test_evidence_rejects_unexpected_leading_zero():
    block = (
        "Record IDs:\n"
        "TEST:01\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected record IDs",
    )

def test_evidence_rejects_empty_actual_collection():
    block = (
        "Record IDs:\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected record IDs",
    )


def test_evidence_rejects_nonempty_actual_for_empty_expected():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        [],
        "Expected record IDs",
    )

def test_evidence_ignores_record_id_in_message():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM\n"
        "Message: Additional reference TEST:99"
    )

    assert_evidence(block, ["TEST:1"])


def test_evidence_ignores_record_before_start_boundary():
    block = (
        "TEST:99\n"
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence(block, ["TEST:1"])


def test_evidence_ignores_record_after_end_boundary():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM\n"
        "TEST:99"
    )

    assert_evidence(block, ["TEST:1"])


def test_evidence_rejects_expected_id_only_in_message():
    block = (
        "Record IDs:\n"
        "TEST:99\n"
        "Severity: MEDIUM\n"
        "Message: Reference TEST:1"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected record IDs",
    )


def test_evidence_ignores_embedded_boundary_text():
    block = (
        "Message: Record IDs:\n"
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM\n"
        "Message: Severity: HIGH"
    )

    assert_evidence(block, ["TEST:1"])


def test_evidence_ignores_blank_lines_outside_collection():
    block = (
        "\n"
        "Alert ID: ALERT-0001\n"
        "\n"
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM\n"
        "\n"
        "Message: Simulated alert\n"
        "\n"
    )

    assert_evidence(block, ["TEST:1"])

def test_evidence_rejects_multiple_complete_alerts():
    block = (
        "Alert ID: ALERT-0001\n"
        "Rule ID: RULE_A\n"
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM\n"
        "Message: First alert\n"
        "\n"
        "Alert ID: ALERT-0002\n"
        "Rule ID: RULE_B\n"
        "Record IDs:\n"
        "TEST:2\n"
        "Severity: LOW\n"
        "Message: Second alert"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Record IDs line, found 2",
    )


def test_evidence_rejects_multiple_alerts_with_identical_evidence():
    block = (
        "Alert ID: ALERT-0001\n"
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM\n"
        "\n"
        "Alert ID: ALERT-0002\n"
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Record IDs line, found 2",
    )

def test_evidence_mismatch_diagnostic_identifies_both_lists():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:99\n"
        "Severity: MEDIUM"
    )

    expected = ["TEST:1", "TEST:2"]
    actual = ["TEST:1", "TEST:99"]

    try:
        assert_evidence(block, expected)
    except AssertionError as exc:
        message = str(exc)

        assert str(expected) in message
        assert str(actual) in message
    else:
        raise AssertionError(
            "Expected evidence mismatch"
        )


def test_evidence_start_diagnostic_identifies_actual_count():
    block = (
        "Record IDs:\n"
        "Record IDs:\n"
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Record IDs line, found 3",
    )


def test_evidence_end_diagnostic_identifies_actual_count():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM\n"
        "Severity: HIGH\n"
        "Severity: LOW"
    )

    assert_evidence_verification_fails(
        block,
        ["TEST:1"],
        "Expected 1 Severity line, found 3",
    )


def test_evidence_order_diagnostic_identifies_boundaries():
    block = (
        "Severity: MEDIUM\n"
        "TEST:1\n"
        "Record IDs:"
    )

    try:
        assert_evidence(block, ["TEST:1"])
    except AssertionError as exc:
        message = str(exc)

        assert "Severity" in message
        assert "Record IDs" in message
        assert "before" in message
    else:
        raise AssertionError(
            "Expected reversed boundary rejection"
        )

def test_evidence_preserves_expected_list_after_success():
    block = (
        "Record IDs:\n"
        "TEST:2\n"
        "TEST:1\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    expected = ["TEST:2", "TEST:1", "TEST:2"]
    original = expected.copy()

    assert_evidence(block, expected)

    assert expected == original


def test_evidence_preserves_expected_list_after_failure():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    expected = ["TEST:2", "TEST:1", "TEST:2"]
    original = expected.copy()

    assert_evidence_verification_fails(
        block,
        expected,
        "Expected record IDs",
    )

    assert expected == original

def test_evidence_success_is_repeatable():
    block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    expected = ["TEST:1", "TEST:2"]

    for _ in range(3):
        assert_evidence(block, expected)


def test_evidence_failure_is_repeatable():
    block = (
        "Record IDs:\n"
        "TEST:99\n"
        "Severity: MEDIUM"
    )

    expected = ["TEST:1"]

    for _ in range(3):
        assert_evidence_verification_fails(
            block,
            expected,
            "Expected record IDs",
        )


def test_evidence_isolates_different_successful_calls():
    first_block = (
        "Record IDs:\n"
        "TEST:1\n"
        "TEST:2\n"
        "Severity: MEDIUM"
    )

    second_block = (
        "Record IDs:\n"
        "TEST:99\n"
        "Severity: LOW"
    )

    empty_block = (
        "Record IDs:\n"
        "Severity: HIGH"
    )

    assert_evidence(
        first_block,
        ["TEST:1", "TEST:2"],
    )

    assert_evidence(
        second_block,
        ["TEST:99"],
    )

    assert_evidence(empty_block, [])

    assert_evidence(
        first_block,
        ["TEST:1", "TEST:2"],
    )


def test_evidence_failure_does_not_affect_subsequent_success():
    valid_block = (
        "Record IDs:\n"
        "TEST:1\n"
        "Severity: MEDIUM"
    )

    invalid_block = (
        "Record IDs:\n"
        "TEST:99\n"
        "Severity: MEDIUM"
    )

    assert_evidence(valid_block, ["TEST:1"])

    assert_evidence_verification_fails(
        invalid_block,
        ["TEST:1"],
        "Expected record IDs",
    )

    assert_evidence_verification_fails(
        "Record IDs:\nTEST:1",
        ["TEST:1"],
        "Expected 1 Severity line, found 0",
    )

    assert_evidence(valid_block, ["TEST:1"])

if __name__ == "__main__":
    run_tests(globals())