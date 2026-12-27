# Network Intrusion Detection System (NIDS)

## 1. Project Overview

This project is a Python-based Network Intrusion Detection System prototype developed as a personal cybersecurity and programming learning project.

Its purpose is to explore network traffic analysis, detection algorithms, behavioural profiling and software architecture through independent implementation and experimentation.

The current implementation operates on structured network connection records using offline batch processing rather than live network monitoring.

The project explores concepts including:

- Network traffic analysis.
- Policy-based intrusion detection.
- Behavioural anomaly detection.
- Indicator-based detection.
- Data validation and normalisation.
- Algorithm design and computational complexity.
- Modular software architecture.
- Detection evidence and alert reporting.

## 2. Development Environment

| Component | Version |
|---|---|
| Python | 3.15.2 |
| PowerShell | 5.1.26100.10248 |

The environment versions were recorded during Phase 1 repository inspection.

## 3. Current Capabilities

The system currently supports:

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

### Supported Detection Rules

| Rule ID | Detection approach | Severity | Default enabled |
|---|---|---|---|
| UNUSUAL_DST_PORT | Static policy comparison | LOW | Yes |
| HIGH_CONNECTION_FREQUENCY | Behavioural threshold | MEDIUM | No |
| DESTINATION_DIVERSITY | Behavioural threshold | MEDIUM | No |
| KNOWN_MALICIOUS_IP | Configured indicator matching | HIGH | No |

Alert severity represents configured detection priority rather than independently established maliciousness, confidence or operational impact.

## 4. System Architecture

The architecture separates ingestion, validation, configuration, detection, reporting and application orchestration.

### Production Components

| Component | Responsibility |
|---|---|
| `main.py` | Application orchestration and rule initialisation |
| `models.py` | Shared data contracts |
| `config.py` | Application and rule configuration |
| `parser.py` | CSV ingestion |
| `validator.py` | Connection validation |
| `normaliser.py` | IP address canonicalisation |
| `reporter.py` | Processing statistics and reporting |
| `detection_engine.py` | Rule execution and alert identification |
| `detection_reporter.py` | Detection statistics and reporting |
| `rules/base.py` | Abstract detection rule interface |
| `rules/unusual_port.py` | Unusual destination port detection |
| `rules/high_connection_frequency.py` | Connection frequency detection |
| `rules/destination_diversity.py` | Destination diversity detection |
| `rules/known_malicious_ip.py` | Configured IP indicator matching |

### Application Processing Lifecycle

1. Retrieve and validate application configuration.
2. Initialise enabled detection rules independently.
3. Construct the detection engine if at least one rule initialises successfully.
4. Parse the input dataset.
5. Validate and categorise parsed records.
6. Verify categorisation integrity.
7. Generate and display processing statistics.
8. Select valid and warning records.
9. Canonicalise eligible record IP addresses.
10. Sort eligible records chronologically.
11. Execute successfully initialised detection rules.
12. Combine initialisation and execution failures.
13. Construct the detection result.
14. Generate and display detection statistics.

## 5. Shared Data Contracts

| Model | Purpose |
|---|---|
| `NetworkConnection` | Structured network activity |
| `ValidationIssue` | Parsing and validation diagnostics |
| `Record` | Traceable processing unit |
| `Alert` | Detection output |
| `RuleFailure` | Rule failure information |
| `DetectionResult` | Aggregated detection outcome |

Alerts reference contributing records through record identifiers rather than embedding complete Record objects.

### Detection Contracts

The existing detection architecture operates according to the following expectations:

- Detection inputs consist of eligible, validated records.
- Warning records remain eligible for detection.
- Input records are sorted chronologically.
- Source and destination IP addresses are canonicalised before detection.
- Detection rules observe records without intentionally modifying them.
- Rules return lists of Alert objects.
- Rules leave alert identifiers unassigned.
- The detection engine assigns sequential alert identifiers.
- Alert evidence references contributing record identifiers.
- The `first_seen` field represents the earliest contributing observation.
- Existing behavioural observation state is local to each detection invocation.

The normalisation stage intentionally modifies eligible connection IP fields in place while preserving record identity and other connection fields.

## 6. Configuration and Usage

### Running the Application

From the NIDS project root, execute:

```bash
python main.py
```

The application reads the configured CSV dataset and displays processing and detection reports.

### Configuration Architecture

Application and detection rule settings are defined in `config.py`.

Each detection rule has a dedicated configuration dataclass. `NIDSConfig` contains application-level settings and nested rule configurations.

Mutable default configurations are independently constructed using `default_factory`.

Generic rule construction uses keyword arguments derived from configuration object attributes. Configuration field names must therefore agree with the corresponding rule constructor parameters.

Configurable settings include:

- Input dataset path.
- Enabled detection rules.
- Protocol-specific common destination ports.
- Connection frequency thresholds.
- Destination diversity thresholds.
- Behavioural observation window durations.
- Alert cooldown durations.
- Configured IP indicators.
- Individual alert detail visibility.

The default configuration enables only `UNUSUAL_DST_PORT`.

Configuration is currently managed through Python code rather than an external configuration interface.

## 7. Detection Methodology

### 7.1 Unusual Destination Port

This rule compares individual connection destination ports against configured protocol-specific common-port sets.

| Characteristic | Implementation |
|---|---|
| Approach | Static policy comparison |
| Analysis unit | Individual connection |
| Measurement | Destination port membership |
| Severity | LOW |
| Evidence | One record per alert |
| Historical observation state | None |

An unusual destination port represents a deviation from the configured port policy rather than proof of malicious activity.

### 7.2 High Connection Frequency

This rule identifies sources generating a configured number of connections within an inclusive sliding temporal window.

| Characteristic | Implementation |
|---|---|
| Approach | Static behavioural threshold |
| Grouping | Source IP |
| Measurement | Connection count |
| State representation | Per-source deque |
| Alert suppression | Per-source cooldown |
| Severity | MEDIUM |
| Evidence | Contributing window records |
| Observation state lifetime | Detection invocation |

Chronological processing allows observations outside the active temporal window to be removed as new connections are encountered.

The rule applies a fixed threshold rather than learning the expected connection frequency of individual sources.

### 7.3 Destination Diversity

This rule identifies sources communicating with a configured number of distinct destination IP addresses within an inclusive sliding temporal window.

| Characteristic | Implementation |
|---|---|
| Approach | Static behavioural threshold |
| Grouping | Source IP |
| Measurement | Distinct destination IP count |
| State representation | Per-source deque and destination occurrence counter |
| Alert suppression | Per-source cooldown |
| Severity | MEDIUM |
| Evidence | Contributing window records |
| Observation state lifetime | Detection invocation |

Destination occurrence counters distinguish unique destinations from repeated connections to the same destination.

The rule applies a fixed diversity threshold rather than learning expected destination behaviour.

### 7.4 Known Malicious IP

This rule compares observed source and destination IP addresses against a configured set of canonical IP indicators.

| Characteristic | Implementation |
|---|---|
| Approach | Configured indicator matching |
| Analysis unit | Individual connection |
| Matching | Exact canonical IP membership |
| Endpoint coverage | Source and destination |
| Severity | HIGH |
| Evidence | One record per matching endpoint |
| Maximum alerts per record | Two |
| Observation history | None |

Configured IP indicators are normalised during rule initialisation. Observed connection IP addresses are normalised during record preparation.

Source and destination matches generate independent alerts.

Configured indicator membership is a detection signal rather than independent proof of malicious activity. The system does not currently retrieve or maintain external threat intelligence feeds.

## 8. Failure Isolation and Reporting

Application-level configuration errors involving invalid configuration objects or unsupported enabled rule identifiers are fatal.

Individual enabled rule initialisation failures are recorded without preventing other rules from initialising.

Exceptions raised by individual detection methods are recorded without preventing subsequent rules from executing.

RuleFailure records include:

- Rule identifier.
- Exception type.
- Exception message.
- Failure stage.

Supported failure stages are `INITIALISATION` and `EXECUTION`.

Malformed rule outputs and errors occurring during engine-side alert processing are not fully isolated by the current implementation.

### Detection Execution Status

| Status | Meaning |
|---|---|
| COMPLETED | All enabled rules succeeded |
| PARTIAL | Some enabled rules failed |
| FAILED | All enabled rules failed |
| DISABLED | No detection rules were enabled |

Rule coverage distinguishes supported, enabled, disabled, successful and failed rules.

Detection reporting includes alert counts, severity distributions, per-rule statistics, unique affected records, individual alert evidence and rule failure information.

## 9. State Management

| State | Lifetime |
|---|---|
| Rule collection | Engine instance |
| Alert ID counter | Engine instance |
| Rule configuration | Rule instance |
| Alerts and failures | Detection invocation |
| Behavioural sliding windows | Detection invocation |

The current behavioural rules maintain temporary observation histories during detection.

These histories do not constitute persistent behavioural profiles. Historical learning across detection invocations is not currently implemented.

## 10. Computational Characteristics

Let:

- n represent the number of eligible records.
- m represent the number of configured IP indicators.
- E represent the number of generated evidence references.

| Rule | Estimated detection time |
|---|---|
| Unusual destination port | O(n) |
| High connection frequency | O(n + E) |
| Destination diversity | O(n + E) |
| Known malicious IP | O(n) |

Known Malicious IP initialisation requires approximately O(m) time.

Chronological sorting has a worst-case time complexity of O(n log n).

The behavioural rules maintain per-source observation state. Inactive source histories may remain allocated during detection, while overlapping evidence windows may increase output costs.

These estimates assume average constant-time hash table operations and represent theoretical computational characteristics rather than measured benchmark results.

## 11. Dataset and Example Results

### Reference Dataset

- Traffic dataset: `data/network_traffic_v1.csv`
- Ground truth annotations: `tests/ground_truth_v1.csv`

| Measurement | Count |
|---|---:|
| Total records | 35 |
| Parser failures | 0 |
| Invalid records | 0 |
| Warning records | 1 |
| Valid records | 34 |
| Eligible records | 35 |
| Annotated scenarios | 7 |

### Controlled Detection Demonstrations

| Configuration | Alerts | Unique affected records | Affected percentage |
|---|---:|---:|---:|
| Default configuration | 1 | 1 | 2.86% |
| Known Malicious IP only | 13 | 7 | 20.00% |
| All four rules | 16 | 12 | 34.29% |

The combined demonstration used:

- Connection frequency threshold: 5.
- Destination diversity threshold: 4.
- Observation window: 10 seconds for both behavioural rules.
- Cooldown duration: 5 seconds for both behavioural rules.
- Three simulated IP indicators.

The configured demonstration indicators do not represent verified real-world malicious addresses.

### Combined Demonstration Severity Distribution

| Severity | Alerts |
|---|---:|
| CRITICAL | 0 |
| HIGH | 13 |
| MEDIUM | 2 |
| LOW | 1 |
| **Total** | **16** |

The combined demonstration generated 23 evidence references across 12 unique affected records.

Multiple alerts can reference the same record. Consequently, the number of alerts and evidence references does not necessarily equal the number of unique affected records.

### Interpretation

These demonstrations establish agreement with configured detection policies on a simulated dataset.

They do not establish real-world detection accuracy, precision, recall, operational throughput or deployment readiness.

## 12. Current Limitations

### Detection Limitations

- Offline batch processing rather than live network monitoring.
- Static behavioural thresholds rather than learned expectations.
- No persistent historical behavioural profiles.
- Independent alerts without correlation.
- Fixed rule-level severity.
- No detection confidence or contextual risk assessment.
- No external threat intelligence lifecycle management.
- No automated prevention.

### Architectural Limitations

- Rule registration information is maintained across multiple components.
- Configuration construction depends on matching field and constructor names.
- Application-level configuration validation is incomplete.
- Shared data models are mutable.
- Severity and status values use unrestricted strings.
- Alert measurements are primarily represented through human-readable messages.
- Rule output validation and failure isolation are incomplete.
- Record integrity checking primarily relies on identifiers and counts.
- Inactive source histories may remain allocated during detection.
- Overlapping evidence windows may increase output costs.
- Warning and diagnostic handling is not fully structured.

### Evaluation Limitations

Real-world detection effectiveness, large-scale runtime performance and memory consumption have not been established.

The project is an educational prototype rather than a production-ready security monitoring system.

## 13. Development Direction

The following areas represent potential future learning and development opportunities rather than mandatory requirements.

### Phase 2 — Behavioural Baselines

- Historical behavioural profiles.
- Learning expected network behaviour.
- Baseline-aware detection policies.
- Structured behavioural measurements.
- Evaluation of baseline-aware detection effectiveness.

Separating behavioural profiling from alert generation is a potential architectural direction.

The existing static detection rules provide a foundation for comparing threshold-based detection with baseline-aware approaches.

### Phase 3 — Detection Correlation

- Relationships between independent alerts.
- Alert correlation and aggregation.
- Context-sensitive severity assessment.
- Detection confidence and risk assessment.

### Phase 4 — Testing and Refinement

- Real-world detection effectiveness exploration.
- Runtime and memory efficiency.
- External configuration interfaces.
- Improved diagnostic reporting.
- Stronger configuration and detection output validation.
- Architectural refinement.

### Additional Ideas

- Indicator provenance, freshness and expiry.
- Improved detection interface documentation.
- Reduced rule registration duplication.
- More structured severity and status representations.
- Shared numeric configuration validation.
- Handling extreme temporal configuration values.
- Improved exception message formatting.

The development direction may evolve according to learning interests, practical observations and new architectural requirements.

## 14. Development History

### Phase 1 — Detection Foundation

Phase 1 established the modular ingestion, validation, detection and reporting architecture alongside four independent detection rules.

The completed implementation passed a historical regression suite containing 1,000 tests across 31 test modules.

Historical regression evidence:

`test_baseline_after_known_malicious_ip.csv`

The Phase 1 implementation is preserved through the Git milestone:

`nids-phase-1`

The original Phase 1 architecture reference, development baseline and outstanding-work register are preserved in this revision.

## 15. Development Philosophy

This project prioritises learning, experimentation and independent implementation.

Development primarily involves understanding technical concepts, discussing possible designs, implementing functionality, reviewing source code and observing practical application behaviour.

Automated testing, documentation and architectural refinement are used when they provide meaningful educational or practical value rather than as mandatory development procedures.

The objective is to develop a deeper understanding of cybersecurity and software engineering while enjoying the process of building the system.