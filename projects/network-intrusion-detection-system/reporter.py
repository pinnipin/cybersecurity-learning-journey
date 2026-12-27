def generate_statistics(parser_failed_records, invalid_records, warning_records, valid_records):
    combined_list = parser_failed_records + invalid_records + warning_records + valid_records
    total_records = len(parser_failed_records) + len(invalid_records) + len(warning_records) + len(valid_records)
    successfully_parsed = len(invalid_records) + len(warning_records) + len(valid_records)
    failed_parsing = len(parser_failed_records)
    valid = len(valid_records)
    warning = len(warning_records)
    invalid = len(invalid_records)
    parser_errors = 0
    parser_warnings = 0
    validator_errors = 0
    validator_warnings = 0
    for record in combined_list:
        for parser_issue in record.parser_issues:
            if parser_issue.severity == "ERROR":
                parser_errors += 1
            elif parser_issue.severity == "WARNING":
                parser_warnings += 1
        if record.validation_issues is not None:
            for issue in record.validation_issues:
                if issue.severity == "ERROR":
                    validator_errors += 1
                elif issue.severity == "WARNING":
                    validator_warnings += 1
    records_eligible = len(warning_records) + len(valid_records)
    if total_records > 0:
        eligibility_percentage = records_eligible / total_records * 100
    else:
        eligibility_percentage = 0.0
    output = {
        "ingestion": {
            "total_records": total_records,
            "parsed_records": successfully_parsed,
            "failed_records": failed_parsing
        },
        "categorisation": {
            "valid_records": valid,
            "warning_records": warning,
            "invalid_records": invalid
        },
        "issues": {
            "parser": {
                "errors": parser_errors,
                "warnings": parser_warnings
            },
            "validator": {
                "errors": validator_errors,
                "warnings": validator_warnings
            }
        },
        "eligibility": {
            "eligible_records": records_eligible,
            "percentage": eligibility_percentage
        }
    }
    return output

def format_report(statistics):
    output = "========================================\n  NIDS V1.0 PROCESSING REPORT\n========================================\n\n"
    output += "INGESTION SUMMARY\n"
    output += f"{'Total records:':<25}{statistics['ingestion']['total_records']:>6}\n"
    output += f"{'Successfully parsed:':<25}{statistics['ingestion']['parsed_records']:>6}\n"
    output += f"{'Failed parsing:':<25}{statistics['ingestion']['failed_records']:>6}\n\n"
    output += "RECORD CATEGORISATION\n"
    output += f"{'Valid records:':<25}{statistics['categorisation']['valid_records']:>6}\n"
    output += f"{'Warning records:':<25}{statistics['categorisation']['warning_records']:>6}\n"
    output += f"{'Invalid records:':<25}{statistics['categorisation']['invalid_records']:>6}\n\n"
    output += "DATA QUALITY ISSUES\n"
    output += f"{'Parser errors:':<25}{statistics['issues']['parser']['errors']:>6}\n"
    output += f"{'Parser warnings:':<25}{statistics['issues']['parser']['warnings']:>6}\n"
    output += f"{'Validator errors:':<25}{statistics['issues']['validator']['errors']:>6}\n"
    output += f"{'Validator warnings:':<25}{statistics['issues']['validator']['warnings']:>6}\n\n"
    output += "DETECTION ELIGIBILITY\n"
    output += f"{'Eligible records:':<25}{statistics['eligibility']['eligible_records']:>4}/{statistics['ingestion']['total_records']}\n"
    output += f"{'Eligibility percentage:':<25}{statistics['eligibility']['percentage']:>5.2f}%\n"
    output += "========================================"
    return output