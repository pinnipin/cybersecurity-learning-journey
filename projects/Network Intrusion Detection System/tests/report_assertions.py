REPORT_SECTION_HEADINGS = frozenset({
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
})


def get_section(
    report: str,
    heading: str,
    next_heading: str | None = None
) -> str:
    lines = report.splitlines()
    headings = [line.strip() for line in lines]
    assert headings.count(heading) == 1, (f"Expected exactly one section: {heading}")
    if heading == next_heading:
        raise AssertionError("Starting and next heading are identical")
    start = headings.index(heading) + 1
    if next_heading is None:
        end = len(lines)
        for i in range(start, end):
            line = lines[i]
            stripped = line.strip()
            if stripped in REPORT_SECTION_HEADINGS:
                end = i
                break
    else:
        assert headings.count(next_heading) == 1, (f"Expected exactly one section: {next_heading}")
        end = headings.index(next_heading)
        assert end >= start, (f"Incorrect section order: {heading}")
    return "\n".join(lines[start:end]).strip()


def assert_field(
    section: str,
    label: str,
    expected: str | int | float
) -> None:
    if label is None:
        raise AssertionError("None supplied as label")
    label = str(label).strip()
    if label in ("", ":"):
        raise AssertionError("Empty label provided to assert_field")
    matches = []
    for line in section.splitlines():
        line = line.strip()
        if line.startswith(label):
            remaining = line[len(label):]
            if label[-1] == ":":
                matches.append(remaining.strip())
            else:
                if len(remaining) > 0 and (remaining[0] == ":" or remaining[0].isspace()):
                    value = remaining[1:].strip()
                    matches.append(value)
    if len(matches) > 1:
        raise AssertionError(f"Expected field {label} appeared more than once")
    if len(matches) == 0:
        raise AssertionError(f"Expected field {label} not found")
    if matches[0] != str(expected):
        raise AssertionError(f"Expected value {expected} not found in field {label}. {matches[0]} found instead.")

def assert_evidence(
    alert_block: str,
    expected_record_ids: list[str]
) -> None:
    if alert_block.strip() == "":
        raise AssertionError("Alert block supplied is empty")
    start = []
    end = []
    lines = alert_block.splitlines()
    for line_num, line in enumerate(lines, start=0):
        line = line.strip()
        if line == "Record IDs:":
            start.append(line_num)
        elif line.startswith("Severity:"):
            end.append(line_num)
    if len(start) != 1:
        raise AssertionError(f"Expected 1 Record IDs line, found {len(start)}")
    if len(end) != 1:
        raise AssertionError(f"Expected 1 Severity line, found {len(end)}")
    if start[0] > end[0]:
        raise AssertionError(f"Severity line (index {end[0]}) found before Record IDs line (index {start[0]})")
    record_ids = []
    for line in lines[start[0]+1:end[0]]:
        line = line.strip()
        if line == "":
            raise AssertionError("Empty row found in record ID list")
        record_ids.append(line)
    if record_ids != expected_record_ids:
        raise AssertionError(f"Expected record IDs {expected_record_ids}, found {record_ids} instead")