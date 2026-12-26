# NIDS Phase 1 — Development Baseline

## 1. Milestone Overview

Phase 1 establishes a modular, offline, connection-record-based Network Intrusion Detection System (NIDS) prototype.

The system supports configurable policy-based detection, static behavioural threshold detection and indicator-based detection.

- Milestone identifier: `nids-phase-1`
- Core implementation status: Complete
- Permanent regression status: PASS
- Consolidation status: Pending final closure

## 2. Development Environment

| Component | Version |
|---|---|
| Python | 3.15.2 |
| PowerShell | 5.1.26100.10248 |
| Git | 2.54.0.windows.1 |
| Development branch | main |
| Pre-milestone commit | df08596 |

The environment versions were recorded during Phase 1 repository inspection.

## 3. Implemented Capabilities

- CSV connection-record ingestion.
- Structured parsing and validation diagnostics.
- Record categorisation and integrity verification.
- IPv4 and IPv6 address normalisation.
- Chronological preparation of eligible records.
- Independently configurable detection rules.
- Rule initialisation and execution failure isolation within defined boundaries.
- Sequential alert identification.
- Evidence traceability through record identifiers.
- Processing and detection statistics.
- Human-readable reports.

## 4. Supported Detection Rules

| Rule ID | Severity | Default enabled |
|---|---|---|
| UNUSUAL_DST_PORT | LOW | Yes |
| HIGH_CONNECTION_FREQUENCY | MEDIUM | No |
| DESTINATION_DIVERSITY | MEDIUM | No |
| KNOWN_MALICIOUS_IP | HIGH | No |

## 5. Regression Verification

| Measurement | Result |
|---|---:|
| Expected test modules | 31 |
| Discovered test modules | 31 |
| Passed test modules | 31 |
| Failed test modules | 0 |
| Missing test modules | 0 |
| Unexpected test modules | 0 |
| Expected permanent tests | 1000 |
| Verified permanent tests | 1000 |
| Regression pass rate | 100% |
| Aggregate exit code | 0 |
| CSV export verification | PASS |

Official regression evidence:

`test_baseline_after_known_malicious_ip.csv`

The regression evidence contains 31 module result rows and six columns.

## 6. Dataset Reference

- Traffic dataset: `data/network_traffic_v1.csv`
- Ground truth annotations: `tests/ground_truth_v1.csv`
- Total records: 35
- Parser failures: 0
- Invalid records: 0
- Warning records: 1
- Valid records: 34
- Eligible records: 35
- Annotated scenarios: 7

## 7. Controlled Detection Demonstrations

| Configuration | Alerts | Unique affected records | Affected percentage |
|---|---:|---:|---:|
| Default configuration | 1 | 1 | 2.86% |
| Known Malicious IP only | 13 | 7 | 20.00% |
| All four rules | 16 | 12 | 34.29% |

The combined demonstration used a frequency threshold of 5, a diversity threshold of 4, a window of 10 seconds and a cooldown of 5 seconds for both behavioural rules.

The demonstration IOC set contained three addresses designated as simulated indicators. These designations do not represent verified real-world malicious addresses.

Combined demonstration severity distribution:

| Severity | Count |
|---|---:|
| CRITICAL | 0 |
| HIGH | 13 |
| MEDIUM | 2 |
| LOW | 1 |

The combined demonstration generated 23 evidence references across 12 unique affected records.

## 8. Verification Boundaries

The permanent regression establishes agreement with tested implementation requirements.

The controlled demonstrations establish agreement with configured detection policies on a simulated dataset.

Neither establishes real-world detection accuracy, precision, recall, operational throughput or deployment readiness.

## 9. Known Limitations

- Offline batch processing rather than live network monitoring.
- Static behavioural thresholds.
- No historical behavioural profiles.
- Independent alerts without correlation.
- Fixed rule-level severity.
- No external threat intelligence lifecycle management.
- No automated prevention.
- No large-scale performance evaluation.

Outstanding improvements are recorded in `technical_debt.md`.

## 10. Baseline Preservation Policy

Preserve the production source, permanent tests, test support modules, dataset, ground truth annotations and regression evidence.

Generated Python bytecode is not part of the source baseline.

Future development should preserve verified Phase 1 behaviour unless a deliberate, documented requirement changes it.

The Phase 1 Git milestone provides the reference for subsequent behavioural baseline development.