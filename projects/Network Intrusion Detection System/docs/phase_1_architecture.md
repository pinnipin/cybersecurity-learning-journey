# NIDS Phase 1 — Architecture Reference

## 1. Architectural Scope

The NIDS is an offline batch-processing prototype operating on structured network connection records.

Its architecture separates ingestion, validation, configuration, detection, reporting and application orchestration.

## 2. Production Components

| Component | Responsibility |
|---|---|
| main.py | Application orchestration and rule initialisation |
| models.py | Shared data contracts |
| config.py | Application and rule configuration |
| parser.py | CSV ingestion |
| validator.py | Connection validation |
| normaliser.py | IP address canonicalisation |
| reporter.py | Processing statistics and reporting |
| detection_engine.py | Rule execution and alert identification |
| detection_reporter.py | Detection statistics and reporting |
| rules/base.py | Abstract detection rule interface |
| rules/unusual_port.py | Unusual destination port detection |
| rules/high_connection_frequency.py | Connection frequency detection |
| rules/destination_diversity.py | Destination diversity detection |
| rules/known_malicious_ip.py | Configured IP indicator matching |

## 3. Application Processing Lifecycle

1. Retrieve application configuration.
2. Validate enabled rule identifiers.
3. Initialise enabled detection rules independently.
4. Construct the detection engine when at least one rule initialises successfully.
5. Parse the input dataset.
6. Validate and categorise parsed records.
7. Verify categorisation integrity.
8. Generate and display processing statistics.
9. Select valid and warning records.
10. Canonicalise eligible record IP addresses.
11. Sort eligible records chronologically.
12. Execute successfully initialised detection rules.
13. Combine initialisation and execution failures.
14. Construct the detection result.
15. Generate and display detection statistics.

## 4. Shared Data Contracts

| Model | Purpose |
|---|---|
| NetworkConnection | Structured network activity |
| ValidationIssue | Parsing and validation diagnostics |
| Record | Traceable processing unit |
| Alert | Detection output |
| RuleFailure | Rule failure information |
| DetectionResult | Aggregated detection outcome |

Alerts reference contributing records through record identifiers rather than embedding complete Record objects.

## 5. Established Detection Contracts

The following describes the existing architectural expectations, including expectations not yet fully documented in the abstract interface.

- Detection inputs consist of eligible, validated records.
- Warning records remain eligible for detection.
- Input records are sorted chronologically.
- Source and destination IP addresses are canonicalised before detection.
- Detection rules observe records without intentionally modifying them.
- Rules return lists of Alert objects.
- Rules leave alert identifiers unassigned.
- The detection engine assigns sequential alert identifiers.
- Alert evidence references contributing record identifiers.
- The first_seen field represents the earliest contributing observation.
- Existing behavioural observation state is local to each detection invocation.

The normalisation stage intentionally modifies eligible connection IP fields in place while preserving record identity and other connection fields.

## 6. Configuration Architecture

Each detection rule has a dedicated configuration dataclass.

NIDSConfig contains application-level settings and nested rule configurations.

Mutable default configurations are independently constructed using default_factory.

Generic rule construction uses keyword arguments derived from the configuration object's attributes. Configuration field names must therefore agree with the corresponding rule constructor parameters.

The default configuration enables only UNUSUAL_DST_PORT.

## 7. Detection Capability Reference

### 7.1 Unusual Destination Port

- Approach: Static policy comparison.
- Analysis unit: Individual connection.
- Measurement: Destination port membership in configured protocol-specific common-port sets.
- Severity: LOW.
- Evidence: One record per alert.
- Historical observation state: None.

### 7.2 High Connection Frequency

- Approach: Static behavioural threshold.
- Grouping: Source IP.
- Measurement: Connection count within an inclusive sliding temporal window.
- State representation: Per-source deque.
- Alert suppression: Per-source cooldown.
- Severity: MEDIUM.
- Evidence: Contributing window records.
- Observation state lifetime: Detection invocation.

### 7.3 Destination Diversity

- Approach: Static behavioural threshold.
- Grouping: Source IP.
- Measurement: Distinct destination IP count within an inclusive sliding temporal window.
- State representation: Per-source deque and destination occurrence counter.
- Alert suppression: Per-source cooldown.
- Severity: MEDIUM.
- Evidence: Contributing window records.
- Observation state lifetime: Detection invocation.

### 7.4 Known Malicious IP

- Approach: Configured indicator matching.
- Analysis unit: Individual connection.
- Matching: Exact canonical IP membership.
- Endpoint coverage: Source and destination.
- Severity: HIGH.
- Evidence: One record per matching endpoint.
- Maximum alerts per record: Two.
- Observation history: None.

Configured indicator membership is a detection signal rather than independent proof of malicious activity.

## 8. Failure Isolation

Application-level configuration errors involving invalid configuration objects or unsupported enabled rule identifiers are fatal.

Individual enabled rule initialisation failures are recorded without preventing other rules from initialising.

Exceptions raised by individual detection methods are recorded without preventing subsequent rules from executing.

RuleFailure records include the rule identifier, exception type, message and failure stage.

Supported failure stages are INITIALISATION and EXECUTION.

Malformed rule outputs and errors occurring during engine-side alert processing are not fully isolated by the current implementation.

## 9. Detection Execution Status

| Status | Meaning |
|---|---|
| COMPLETED | All enabled rules succeeded |
| PARTIAL | Some enabled rules failed |
| FAILED | All enabled rules failed |
| DISABLED | No detection rules were enabled |

Rule coverage distinguishes supported, enabled, disabled, successful and failed rules.

## 10. State Management

| State | Lifetime |
|---|---|
| Rule collection | Engine instance |
| Alert ID counter | Engine instance |
| Rule configuration | Rule instance |
| Alerts and failures | Detection invocation |
| Behavioural sliding windows | Detection invocation |

Historical behavioural profiles are not currently implemented.

## 11. Computational Characteristics

Let n represent eligible record count, m represent configured IOC count and E represent generated evidence references.

| Rule | Estimated detection time |
|---|---|
| Unusual destination port | O(n) |
| High connection frequency | O(n + E) |
| Destination diversity | O(n + E) |
| Known malicious IP | O(n) |

IOC initialisation requires approximately O(m) time.

Chronological sorting has a worst-case time complexity of O(n log n).

These estimates assume average constant-time hash table operations. They are theoretical estimates rather than benchmark results.

## 12. Architectural Limitations

- Rule registration information is maintained across multiple components.
- Configuration construction depends on matching field and constructor names.
- Shared data models are mutable.
- Severity and status values use unrestricted strings.
- Alert measurements are primarily represented through human-readable messages.
- Rule output validation is incomplete.
- Inactive source histories may remain allocated during detection.
- Overlapping evidence windows may increase output costs.

## 13. Phase 2 Integration Direction

Phase 2 will investigate historical behavioural profiles and baseline-aware detection.

The existing Phase 1 rules should remain available as verified static detection capabilities.

Separating behavioural profiling from alert generation is a proposed architectural direction, subject to Phase 2 requirements and design.

No persistent profile model, learning algorithm or final integration interface has been approved by this reference.