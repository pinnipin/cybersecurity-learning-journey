# Network Intrusion Detection System (NIDS)

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Development Environment](#2-development-environment)
3. [Current Capabilities](#3-current-capabilities)
4. [System Architecture](#4-system-architecture)
5. [Shared Data Contracts](#5-shared-data-contracts)
6. [Configuration and Usage](#6-configuration-and-usage)
7. [Detection Methodology](#7-detection-methodology)
8. [Failure Isolation and Reporting](#8-failure-isolation-and-reporting)
9. [State Management](#9-state-management)
10. [Computational Characteristics](#10-computational-characteristics)
11. [Dataset and Example Results](#11-dataset-and-example-results)
12. [Current Limitations](#12-current-limitations)
13. [Development Direction](#13-development-direction)
14. [Development History](#14-development-history)
15. [Development Philosophy](#15-development-philosophy)

---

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
- Exact evidence membership correlation and investigation prioritisation.

**Current milestone:** Phase 3 complete — Phase 4 (System Refinement and Analyst Usability) next.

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
- Per-source statistical behavioural profiles and readiness tracking.
- Event-driven sliding-window measurements across five behavioural metrics.
- Online cumulative mean and population variance using Welford's algorithm.
- Configurable anomaly thresholds, deviation directions and standard deviation floors.
- IOC-aware baseline learning protection and anomaly rejection.
- Structured behavioural anomaly evidence and magnitude-based alert severity.
- Metric-level diagnostics and independent behavioural execution reporting.
- Exact shared-record alert correlation using an inverted evidence index.
- Overlapping correlated findings and independent finding preservation.
- Configurable, bounded investigation priority scoring and maximum-member severity assessment.
- Independent correlation and assessment failure handling.
- Correlation statistics and priority-ordered finding reports.

### Supported Static Detection Rules

| Rule ID | Detection approach | Severity | Default enabled |
|---|---|---|---|
| UNUSUAL_DST_PORT | Static policy comparison | LOW | Yes (Phase 1 default) |
| HIGH_CONNECTION_FREQUENCY | Behavioural threshold | MEDIUM | No |
| DESTINATION_DIVERSITY | Behavioural threshold | MEDIUM | No |
| KNOWN_MALICIOUS_IP | Configured indicator matching | HIGH | No |

Alert severity represents configured detection priority rather than independently established maliciousness, confidence or operational impact.

## 4. System Architecture

The architecture separates ingestion, validation, configuration, detection, correlation, finding assessment, reporting and application orchestration.

### High-Level Architecture

The NIDS separates data preparation, static detection, behavioural detection and reporting into independent components coordinated by the application orchestrator.

```mermaid
flowchart TD
    CONFIG["Application Configuration"] --> MAIN["Application Orchestrator"]

    CSV[("Network Traffic CSV")] --> INGEST["Parsing and Validation"]
    MAIN --> INGEST

    INGEST --> PREP["Normalisation and Chronological Sorting"]
    INGEST --> PR["Processing Report"]

    PREP --> STATIC["Static Detection Engine"]
    PREP --> BEH["Behavioural Detection"]

    STATIC --> IOC["IOC Evidence and Execution Context"]
    IOC --> BEH

    STATIC --> SA["Static Alerts"]
    BEH --> BA["Behavioural Alerts"]

    SA --> SR["Static Detection Report"]
    BA --> BR["Behavioural Detection Report"]
    BEH --> BR
    SA --> COMBINE[Combine Available Alerts]
    BA --> COMBINE
    COMBINE --> CORR[Correlation Engine]
    CORR --> FIND[Correlated and Independent Findings]
    FIND --> ASSESS[Finding Prioritiser]
    FIND --> CR[Correlation Report]
    ASSESS --> CR
```

Static detection precedes behavioural execution so that IOC evidence can inform baseline learning protection. Both detection components retain independent execution results and reporting responsibilities.

Alert correlation consumes successfully generated alerts from both detection layers. Finding construction is separate from assessment, allowing unassessed findings to remain available when prioritisation fails.


### Foundation Components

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

### Behavioural Components

| Component | Responsibility |
|---|---|
| `StatisticalSummary` | Online cumulative statistics |
| `BehaviouralProfile` | Per-source learned metric summaries |
| `BehaviouralWindow` | Active connection entries and aggregate measurements |
| `BehaviouralMeasurementGenerator` | Generate observations from chronological connections |
| `AnomalyEvaluator` | Evaluate metrics against the existing profile |
| `BaselineManager` | Readiness, evaluation and protected learning |
| `BehaviouralAlertGenerator` | Convert anomaly evidence into alerts |
| `ioc_context_builder.py` | Extract IOC evidence and determine execution context |
| `behavioural_alert_executor.py` | Behavioural alert generation and failure isolation |
| `behavioural_reporter.py` | Behavioural statistics, diagnostics and reporting |

### Correlation Components

| Component | Responsibility |
|---|---|
| `CorrelationEngine` | Index alert evidence and construct exact membership findings |
| `FindingPrioritiser` | Determine categorical severity and normalised investigation priority |
| `CorrelationInitialisationResult` | Track independent component initialisation outcomes |
| `CorrelationExecutionResult` | Retain constructed findings and correlation outcome |
| `FindingAssessmentExecutionResult` | Track assessment coverage and failures |
| `correlation_reporter.py` | Generate aggregate statistics and ordered finding details |

### Application Processing Lifecycle

The application follows a sequential processing lifecycle consisting of initialisation, data preparation, static detection, behavioural detection, correlation, assessment and reporting.

```mermaid
flowchart TD
    START([Application Start]) --> CONFIG[Load Application Configuration]

    subgraph INIT["1. Initialisation"]
        CONFIG --> RULES[Initialise Enabled Static Rules]
        RULES --> ENGINE[Construct Engine if Rules Available]
        ENGINE --> BINIT[Initialise Behavioural Components]
        BINIT --> CINIT[Initialise Correlation and Prioritiser]
    end

    subgraph DATA["2. Data Preparation"]
        CINIT --> PARSE[Parse CSV Dataset]
        PARSE --> VALIDATE[Validate and Categorise Records]
        VALIDATE --> INTEGRITY[Verify Categorisation Integrity]
        INTEGRITY --> PR[Display Processing Report]
        PR --> ELIGIBLE[Select Valid and Warning Records]
        ELIGIBLE --> NORMALISE[Canonicalise IP Addresses]
        NORMALISE --> SORT[Sort Chronologically]
    end

    subgraph STATIC["3. Static Detection"]
        SORT --> EXEC[Execute Available Static Rules]
        EXEC --> FAILURES[Combine Rule Failures]
        FAILURES --> RESULT[Construct Detection Result]
    end

    subgraph BEH["4. Behavioural Detection"]
        RESULT --> IOC[Derive IOC Execution Context]
        IOC --> MEASURE[Generate Behavioural Observations]
        MEASURE --> EVAL[Evaluate Ready Baselines]
        EVAL --> LEARN[Apply Protected Learning]
        LEARN --> EVIDENCE[Retain Anomaly Evidence]
        EVIDENCE --> ALERTS[Generate Behavioural Alerts]
    end

    subgraph CORRELATION["5. Correlation and Assessment"]
        RESULT --> COMBINE[Combine Available Raw Alerts]
        ALERTS --> COMBINE
        COMBINE --> CORR[Construct Findings]
        CORR --> ASSESS[Assess Findings]
    end

    subgraph REPORT["6. Reporting"]
        ASSESS --> STATS[Generate Detection and Correlation Statistics]
        STATS --> REPORTS[Display Static, Behavioural and Correlation Reports]
    end

    REPORTS --> END([Application End])
```

Behavioural components are initialised separately from static rules. Static detection precedes behavioural execution so that IOC evidence can inform learning.

The diagram represents the normal enabled processing path. Disabled components, partial execution and recoverable failures are represented through structured execution results and handled according to the failure isolation architecture.

Correlation does not modify upstream detection or baseline learning. Assessment depends on successful finding construction, but finding construction does not depend on assessment.

## 5. Shared Data Contracts

| Model | Purpose |
|---|---|
| `NetworkConnection` | Structured network activity |
| `ValidationIssue` | Parsing and validation diagnostics |
| `Record` | Traceable processing unit |
| `Alert` | Detection output |
| `RuleFailure` | Rule failure information |
| `DetectionResult` | Aggregated static detection outcome |
| `BehaviouralObservation` | Per-source window measurements |
| `IOCContext` | IOC execution status and window contamination |
| `MetricAnomalyResult` | Structured metric evaluation, including effective standard deviation |
| `AnomalyEvaluationResult` | Combined metric evaluations for an observation |
| `ObservationProcessingResult` | Readiness, evaluation and learning outcome |
| `BehaviouralAnomalyEvidence` | Anomaly evaluation and contributing record snapshot |
| `BehaviouralAlert` | Alert with structured evaluation and anomaly magnitude |
| `BehaviouralExecutionResult` | Behavioural processing outcome and evidence |
| `BehaviouralAlertExecutionResult` | Behavioural alert generation outcome |
| `BehaviouralDetectionFailure` | Behavioural failure stage and exception details |
| `CorrelatedFinding` | Member alerts, grouping evidence, contributing evidence and optional assessment |
| `CorrelationFailure` | Correlation or assessment failure, with optional finding ID |
| `CorrelationInitialisationResult` | Independent engine and prioritiser initialisation statuses |
| `CorrelationExecutionResult` | Findings, input alert count and execution outcome |
| `FindingAssessmentExecutionResult` | Eligible, assessed and unassessed finding counts and failure |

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
- The static engine assigns `ALERT-0001` style identifiers; the behavioural alert executor assigns `BEH-0001` style identifiers within a run.
- Alert evidence references contributing record identifiers.
- The `first_seen` field represents the earliest contributing record, not necessarily the onset of suspicious activity.
- Static rule window state is local to each detection invocation; learned profiles are in-memory and reconstructed on each application run.

The normalisation stage intentionally modifies eligible connection IP fields in place while preserving record identity and other connection fields.

### Correlation Contracts

- Raw alert identifiers must be unique within the combined input.
- Findings retain original member alerts in alert ID order.
- Grouping record IDs identify records with the same exact multi-alert membership.
- Contributing record IDs are the union of all member alert evidence.
- Independent findings contain one alert and no grouping records.
- Every input alert is represented on successful correlation; an alert may appear in multiple findings.
- Finding IDs use the `FIND-0001` format and are assigned deterministically within a correlation invocation.
- Severity and priority are initially `None` and populated by successful assessment. `UNASSESSED` is a presentation label, not a severity.
- `first_seen` is the earliest member alert timestamp.

## 6. Configuration and Usage

### Running the Application

From the NIDS project root, execute:

```bash
python main.py
```

The application reads the configured CSV dataset and displays processing, static detection, behavioural detection and correlation reports. Relative dataset paths are resolved from the working directory.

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
- Behavioural detection enablement and measurement window duration.
- Minimum accepted observations for baseline readiness.
- IOC learning policy.
- Per-metric Z-score, relative and absolute deviation thresholds, directions and standard deviation floors.
- HIGH behavioural severity magnitude boundary.
- Correlation enablement and individual finding detail visibility.
- Finding priority severity weights, bonus limits, anomaly magnitude threshold and repetition decay factor.

The original Phase 1 default enabled only `UNUSUAL_DST_PORT`. Phase 2.5 experiments explicitly enabled all four static rules and behavioural detection. Experimental settings should not be confused with dataclass defaults.

Configuration is currently managed through Python code rather than an external configuration interface.

### Correlation Configuration

`NIDSConfig.correlation` contains a `CorrelationConfig` with an `enabled` flag (default `False`) and a nested `FindingPriorityConfig`. `show_finding_details` defaults to `False` and is independent of `show_alert_details`.

| Priority setting | Default |
|---|---:|
| `severity_scores` | LOW: 20, MEDIUM: 40, HIGH: 60, CRITICAL: 80 |
| `diversity_bonus_per_rule` | 5 |
| `max_diversity_bonus` | 20 |
| `ioc_presence_bonus` | 15 |
| `anomaly_magnitude_threshold` | 5.0 |
| `anomaly_magnitude_bonus` | 10 |
| `max_repetition_bonus` | 5 |
| `repetition_decay_factor` | 0.5 |

For integrated experimentation, enable correlation in addition to the existing Phase 2.5 detection settings:

```python
config.correlation.enabled = True
config.show_finding_details = True
```

Severity weights must be finite, non-negative and strictly increasing. Bonus settings must be finite and non-negative, the anomaly magnitude threshold must exceed 1, and the repetition decay factor must lie strictly between 0 and 1. The theoretical maximum raw score must be finite and positive. The prioritiser copies its configuration during initialisation.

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

### 7.5 Learned Behavioural Detection

Behavioural detection is a separate component rather than a fifth static rule. Each eligible connection updates an inclusive, per-source measurement window. The window produces five metrics: connection count, distinct destination count, bytes sent, bytes received and packet count. Active windows retain contributing record IDs and IOC match information.

Each source has a cumulative profile with online count, mean, population variance, standard deviation, minimum and maximum for each metric. Profiles are `UNINITIALISED`, `LEARNING` or `READY` according to the number of accepted observations. Evaluation uses the prior baseline, before learning from the current observation.

| Condition | Deviation method |
|---|---|
| Actual standard deviation > 0 | Z-score using `max(actual_sd, configured_floor)` |
| Standard deviation = 0 and mean > 0 | Relative deviation: `(observed - mean) / mean` |
| Standard deviation = 0 and mean = 0 | Absolute deviation: `observed - mean` |

#### Metric Evaluation Flow

```mermaid
flowchart TD
    START([Evaluate Metric]) --> SD{Actual SD > 0?}

    SD -->|Yes| FLOOR["Effective SD = max(actual SD, configured floor)"]
    FLOOR --> Z["Z-score"]

    SD -->|No| MEAN{Baseline Mean > 0?}
    MEAN -->|Yes| REL["Relative Deviation"]
    MEAN -->|No| ABS["Absolute Deviation"]

    Z --> THRESHOLD[Apply Method Threshold and Direction]
    REL --> THRESHOLD
    ABS --> THRESHOLD

    THRESHOLD --> CHECK{Anomalous?}
    CHECK -->|Yes| A[Anomalous Metric Result]
    CHECK -->|No| N[Normal Metric Result]

    A --> RESULT([Return MetricAnomalyResult])
    N --> RESULT
```

Each of the five behavioural metrics is evaluated independently against its corresponding statistical summary.

Standard deviation flooring applies only to Z-score calculations with positive actual standard deviations. It does not modify the learned statistical summaries.

Thresholds are inclusive and support upper, lower or two-sided evaluation. The standard deviation floor is configurable per metric, permits zero and does not modify stored statistics or change the zero-variance fallback. Both actual and effective standard deviations are retained in evaluation results (effective SD is absent for non-Z-score methods).

An observation is anomalous if any metric is anomalous. Anomalous observations are excluded from learning, as are observations rejected by IOC protection. Rejected observations still contribute to the active measurement window until expiry.

### 7.6 IOC Learning Protection

A successful IOC rule supplies matched record identifiers. Any match in an active measurement window prevents that observation from updating its profile. Other static rule findings do not automatically prevent learning.

| IOC execution status | FAIL_OPEN | FAIL_CLOSED | CONFIGURATION_AWARE |
|---|---|---|---|
| SUCCESSFUL | Reject contaminated windows | Reject contaminated windows | Reject contaminated windows |
| FAILED | Permit learning subject to anomaly checks | Reject | Reject |
| DISABLED | Permit learning subject to anomaly checks | Reject | Permit learning subject to anomaly checks |

IOC screening and anomaly evaluation remain independent. Accepted observations without successful IOC execution are counted as unprotected learning. No IOC match does not establish that traffic is benign.

### 7.7 Behavioural Alert Generation

For anomalous observations, the executor captures contributing record IDs and the earliest window timestamp. The alert generator calculates the maximum absolute deviation divided by its configured threshold across anomalous metrics. This magnitude determines MEDIUM or HIGH severity using a configurable boundary (default 2.0). It is a heuristic priority measure, not a probability of maliciousness or a calibrated confidence score.

### 7.8 Exact Evidence Membership Correlation

Correlation combines static and behavioural alerts without repeating detection or modifying the raw alerts. An inverted index maps each contributing record ID to the set of alert IDs referencing it. Records with identical multi-alert membership sets are consolidated into a single finding.

```mermaid
flowchart TD
    A[Combined Raw Alerts] --> B[Build Alert Lookup]
    B --> C[Build Record-to-Alert Inverted Index]
    C --> D[Consolidate Identical Multi-alert Memberships]
    D --> E[Construct Correlated Findings]
    D --> F[Identify Non-participating Alerts]
    F --> G[Construct Independent Findings]
    E --> H[Return Findings]
    G --> H
```

For example, if record R1 is referenced by alerts A and B, R2 by A, B and C, and R3 by C and D, the resulting memberships are `{A, B}`, `{A, B, C}` and `{C, D}`. The algorithm does not merge these into a single transitive group. An alert that participates in none of the multi-alert memberships receives an independent finding.

Grouping records explain why a particular membership exists. Contributing records retain all evidence associated with its member alerts, including records not shared by every member. Exact membership avoids transitive chaining but can produce overlapping or subset findings. The number of findings can exceed the number of input alerts.

### 7.9 Finding Assessment

Categorical severity equals the highest member alert severity. Investigation priority is calculated separately using a configurable additive scoring model.

| Contribution | Calculation |
|---|---|
| Base severity | Configured score for highest member severity |
| Rule diversity | `min(max_diversity_bonus, diversity_bonus_per_rule * (distinct_rules - 1))` |
| IOC presence | Fixed bonus if `KNOWN_MALICIOUS_IP` is present |
| Anomaly magnitude | Fixed bonus if any behavioural member reaches the configured magnitude threshold |
| Repetition | `max_repetition_bonus * (1 - repetition_decay_factor ** repetitions)` |

Repetitions equal the member alert count minus the distinct rule count. The repetition bonus has diminishing returns and a shared limit across the entire finding. IOC and anomaly magnitude bonuses are each awarded at most once.

The theoretical maximum raw score is the highest configured severity score plus all four maximum bonuses (130 with default weights). Linear normalisation is applied:

```text
priority_score = raw_score / maximum_raw_score * 100
```

The denominator is configuration-based rather than derived from observed findings. Scores are validated against the 0–100 range with a small floating-point tolerance and clamped only to correct boundary rounding. The finding retains the normalised score rather than the raw score or individual bonus contributions.

```mermaid
flowchart TD
    F[Constructed Finding] --> S[Determine Highest Member Severity]
    S --> B[Base Severity Score]
    F --> D[Rule Diversity Bonus]
    F --> I[IOC Presence Bonus]
    F --> M[Anomaly Magnitude Bonus]
    F --> R[Geometric Repetition Bonus]
    B --> SUM[Raw Score]
    D --> SUM
    I --> SUM
    M --> SUM
    R --> SUM
    SUM --> N[Linear Normalisation to 0–100]
    N --> O[Store Severity and Investigation Priority]
    S --> O
```

Priority is a heuristic ranking under the configured policy, not a probability of maliciousness or calibrated confidence. Distinct rules may use dependent evidence. A HIGH finding can outrank a CRITICAL finding without changing either categorical severity.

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

### Behavioural Execution and Diagnostics

Behavioural initialisation, observation processing and alert generation have separate failure boundaries. Processing or alert generation can return partial results if a failure occurs after successful work. Alert generation is skipped if behavioural detection fails completely; disabled detection is reported separately. Rejected learning is not an execution failure.

The behavioural report includes observation coverage, baseline readiness, accepted and rejected learning, rejection reasons, anomaly evaluation, severity distribution, unique contributing records and failures. Metric diagnostics count normal and anomalous evaluations by metric and deviation method using all evaluated observations, not only alerts. Anomaly percentages use evaluated observations as the denominator; unavailable denominators are displayed as N/A.

### Correlation and Assessment Execution

Correlation and assessment initialise separately. Available raw alerts are processed even if an upstream detector returns partial results. Correlation is all-or-nothing at its execution boundary; assessment is fail-fast and retains the successfully assessed prefix of findings.

| Status | Correlation | Assessment |
|---|---|---|
| COMPLETED | Findings constructed, including an empty result | All eligible findings assessed with an available prioritiser |
| PARTIAL | Not used | Failure after at least one successful assessment |
| FAILED | Initialisation or execution failed | Prioritiser unavailable or first assessment failed |
| DISABLED | Correlation disabled | Correlation disabled |
| SKIPPED | Not used | Correlation failed |

Failure stages include `INITIALISATION`, `CORRELATION_INITIALISATION`, `ASSESSMENT_INITIALISATION`, `CORRELATION` and `ASSESSMENT`. Assessment execution failures include the affected finding ID. Initialisation failures are reported once, rather than duplicated by downstream executors.

The correlation report includes input and represented alert counts, unique correlated and independent alerts, total alert references, finding counts, assessment coverage, severity distribution, priority statistics and separate grouping and contributing record counts. Alert coverage and correlation participation use input alerts as the denominator; assessment coverage uses eligible findings. Unavailable priority statistics display N/A.

Assessed findings are displayed in descending priority order, followed by unassessed findings in creation order. Member alert IDs, severities and rule IDs remain visible, together with grouping record IDs and contributing record counts. Original alert messages remain in the detection reports. Presentation sorting does not modify the original finding sequence.

The four reports retain separate responsibilities. Individual alert and finding detail visibility is configurable; report-level visibility remains a future option.

## 9. State Management

| State | Lifetime |
|---|---|
| Rule collection | Engine instance |
| Alert ID counter | Engine instance |
| Rule configuration | Rule instance |
| Alerts and failures | Detection invocation |
| Static rule sliding windows | Detection invocation |
| Behavioural measurement windows | Measurement generator instance |
| Learned behavioural profiles | Baseline manager instance / application run |
| Behavioural observation results and anomaly evidence | Behavioural execution result |
| Alert lookup, inverted index and membership sets | Correlation invocation |
| Finding ID counter | Correlation invocation |
| Constructed findings and assessment fields | Correlation execution result / application run |
| Priority configuration snapshot and maximum raw score | Prioritiser instance |

### Behavioural Profile Lifecycle

Each source IP maintains an independent behavioural profile whose readiness is determined by the number of accepted observations.

```mermaid
flowchart LR
    START((Start)) --> U

    U["UNINITIALISED<br/>No learned profile"]
    L["LEARNING<br/>Below minimum count"]
    R["READY<br/>Anomaly evaluation enabled"]

    U -->|First accepted observation| L
    L -->|Minimum count reached| R
    U -->|Minimum count is 1| R

    classDef initial fill:#64748b,color:#fff,stroke:#475569
    classDef learning fill:#b45309,color:#fff,stroke:#92400e
    classDef ready fill:#047857,color:#fff,stroke:#065f46

    class U initial
    class L learning
    class R ready
```

#### Readiness States

| State | Description |
|---|---|
| `UNINITIALISED` | No accepted observations or learned profile |
| `LEARNING` | Profile exists but has not reached the minimum accepted observation count |
| `READY` | Profile contains sufficient accepted observations for anomaly evaluation |

#### State Transition Behaviour

- Rejected observations do not advance baseline readiness or update statistical summaries.
- A profile remains in `LEARNING` until the minimum accepted observation count is reached.
- If the minimum observation count is 1, the first accepted observation transitions the source directly to `READY`.
- Readiness is checked before learning from the current observation.
- Once a profile becomes ready, it remains ready for the remainder of the application run.

Learned profiles and active windows are held in memory. Restarting the offline application reconstructs profiles from the configured dataset. Persistence, exponential weighting, rolling statistical baselines and selective analyst-authorised resets are not implemented.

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

Behavioural measurement and cumulative statistical updates take amortised O(n) time for a fixed number of metrics, excluding evidence snapshots and reporting. Capturing contributing records adds O(E) time and storage. Profiles require O(S) storage for S observed sources, active windows retain connection entries, and retained observation results require O(n) storage.

Correlation indexing requires approximately O(A + E) time and storage for A input alerts and E raw alert-to-record evidence references. Consolidating membership sets also incurs hashing and membership materialisation costs proportional to the indexed references. Deterministic sorting adds costs dependent on the number and sizes of distinct memberships.

Finding construction revisits member evidence to form contributing-record unions. If T is the total number of member alert references across findings and U is the sum of the member alerts' evidence lengths across those findings, construction and assessment incur output-dependent work (including O(U) evidence union work and O(T) member traversal, excluding sorting). Overlapping findings can make these quantities substantially larger than the raw input. Priority presentation sorting takes O(F log F) time for F findings; retained evidence and formatted output add further storage costs.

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

### Phase 2 and 2.5 Behavioural Experiments

Small controlled datasets (`behavioural_experiment_v1.csv` and `ioc_window_experiment_v1.csv`) were used to investigate readiness, anomaly magnitude, learning rejection, IOC policy differences and inclusive window expiry.

The integrated synthetic dataset `network_traffic_v2.csv` contains 5,000 records from 18 source IPs. Its companion `ground_truth_v2.csv` annotates 18 records across eight controlled scenarios. The annotations are not exhaustive labels for the background traffic.

| Measurement | Initial integrated run | Calibrated run |
|---|---:|---:|
| Eligible / processed records | 5,000 | 5,000 |
| Ready / observed sources | 16 / 18 | 16 / 18 |
| Evaluated observations | 4,480 | 4,480 |
| Accepted learning | 4,749 | 4,808 |
| Rejected learning | 251 | 192 |
| Unprotected learning | 0 | 0 |
| Behavioural alerts | 250 | 191 |
| HIGH behavioural alerts | 248 | 13 |
| MEDIUM behavioural alerts | 2 | 178 |
| Anomaly percentage | 5.58% | 4.26% |
| Unique behavioural contributing records | 479 | 367 |
| Static alerts | 6 | 6 |
| Unique static affected records | 13 | 13 |

All four static rules and both behavioural execution stages completed successfully. The calibrated run contained 4,922 valid and 78 warning records, with no invalid records or parser failures.

Threshold experiments were followed by standard deviation flooring. Compared with the immediately preceding run, flooring reduced behavioural alerts from 243 to 191 and HIGH alerts from 193 to 13. The final metric diagnostics were:

| Metric | Anomalous evaluations | Percentage of 4,480 evaluations |
|---|---:|---:|
| Connection count | 10 | 0.22% |
| Destination count | 5 | 0.11% |
| Bytes sent | 122 | 2.72% |
| Bytes received | 132 | 2.95% |
| Packet count | 69 | 1.54% |

Metric anomaly counts overlap and must not be added to calculate anomalous observations.

The detailed calibrated report supports scenario-level coverage of all eight injected scenarios across static and behavioural detection. All 13 HIGH behavioural alerts were associated with the controlled source. These findings do not establish record-level recall, false-positive rates or generalisation. The 197 raw alerts are not necessarily 197 distinct events; combined unique affected records require a union of evidence IDs.

The experimental calibration is provisional. Static thresholds were retained, and further tuning against the same dataset was deferred to avoid overfitting.

### Phase 3 Integrated Correlation Experiments

The calibrated Phase 2.5 dataset and detection settings were retained. Correlation consumed six static and 191 behavioural alerts. Enabling correlation did not change the observed upstream detection statistics.

| Measurement | Default priority weights |
|---|---:|
| Input / represented alerts | 197 / 197 |
| Alert coverage | 100.00% |
| Total findings | 187 |
| Correlated / independent findings | 14 / 173 |
| Unique correlated alerts | 24 |
| Correlation participation | 12.18% |
| Total alert references | 221 |
| Assessed findings | 187 |
| Unique grouping records | 18 |
| Unique contributing records | 369 |
| CRITICAL / HIGH / MEDIUM / LOW findings | 0 / 12 / 174 / 1 |
| Minimum / maximum / mean priority | 15.38 / 65.14 / 32.44 |

FIND-0005 contained seven alerts from three distinct rules, two grouping records and six contributing records. Its HIGH severity yielded a base score of 60, diversity bonus of 10, anomaly magnitude bonus of 10 and repetition bonus of 4.6875. The resulting raw score of 84.6875 normalised to 65.14. No IOC bonus applied.

Increasing the diversity bonus per additional rule from 5 to 10 increased its priority to 72.84, while memberships, evidence coverage and categorical severity remained unchanged. The theoretical maximum remained 130 because the diversity cap was unchanged.

A deliberate invalid repetition decay factor of 1.5 caused `ASSESSMENT_INITIALISATION` to fail with `ValueError`. Correlation still completed with all 187 findings and 100% alert coverage. All findings remained available as unassessed, with priority statistics displayed as N/A. The valid default decay factor is 0.5.

These experiments demonstrate integrated operation, scoring behaviour and initialisation failure isolation on synthetic data. Mid-assessment failure handling was reviewed statically rather than exercised through fault injection. The results do not establish correlation accuracy or production reliability.

## 12. Current Limitations

### Detection Limitations

- Offline batch processing rather than live network monitoring.
- Static rules use fixed thresholds; learned behavioural detection covers only five window metrics.
- Cumulative learning can adapt slowly; persistent anomaly rejection can cause baseline lock-in.
- Initial learning periods lack baseline-aware anomaly evaluation.
- Event-driven measurements do not independently detect inactivity.
- No persistent historical behavioural profiles.
- Exact membership correlation can produce overlapping and subset findings; related finding organisation and filtering are not yet implemented.
- Fixed static rule severity and heuristic behavioural magnitude-based severity.
- Heuristic investigation priority without calibrated confidence or contextual risk assessment.
- Rule diversity does not account for statistical dependence between detection signals.
- Priority scores depend on configuration and do not retain individual scoring contributions.
- No external threat intelligence lifecycle management.
- No automated prevention.

### Architectural Limitations

- Rule registration information is maintained across multiple components.
- Configuration construction depends on matching field and constructor names.
- Application-level configuration validation is incomplete.
- Shared data models are mutable.
- Severity and status values use unrestricted strings.
- Static alert measurements are primarily represented through human-readable messages; behavioural evaluations retain structured metric results.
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

### Completed Phases

- Phase 1 — Detection Foundation.
- Phase 2 — Behavioural Baselines and Protected Learning.
- Phase 2.5 — Integrated Experimentation and Calibration.
- Phase 3 — Alert Correlation and Investigation Prioritisation.

### Deferred Behavioural Enhancements

Rolling or exponentially weighted learning, persistent profiles and analyst-authorised selective resets remain future options. Static detection and IOC protection should remain operational during any future relearning period.

### Phase 4 — System Refinement and Analyst Usability (Next)

- Organise and annotate related or subset findings while preserving exact evidence memberships.
- Filter findings by severity, investigation priority and correlation characteristics.
- Improve priority explainability through individual scoring contributions.
- Introduce external configuration interfaces.
- Explore refined behaviour through integrated synthetic traffic experiments.
- Consider runtime efficiency, diagnostic improvements and stronger validation where useful.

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

### Phase 2 — Behavioural Baselines

Implemented per-source cumulative statistical profiles, readiness-aware anomaly evaluation, IOC learning policies, sliding-window measurements, structured evidence, independent alert generation and behavioural reporting. Practical experiments demonstrated learning protection and configurable severity behaviour.

### Phase 2.5 — Integrated Experimentation and Calibration

Introduced the 5,000-record synthetic experiment, metric diagnostics, per-metric standard deviation flooring and effective standard deviation traceability. Investigated baseline adaptability and static calibration, retaining cumulative learning and existing static settings. The phase concluded with integrated scenario-level evaluation and conceptual preparation for alert correlation.

### Phase 3 — Alert Correlation

Implemented exact evidence membership correlation, deterministic finding construction, independent finding preservation, configurable investigation priority and maximum-member severity assessment. Added separate initialisation and execution boundaries for correlation and assessment, aggregate statistics and priority-ordered finding reporting. Integrated experiments demonstrated complete raw alert representation, scoring configuration changes and preservation of unassessed findings during prioritiser initialisation failure. The phase concluded with architectural reflection on overlapping evidence, dependent detection signals and analyst-facing organisation.

These milestones are educational development milestones, not claims of production readiness or exhaustive verification.

## 15. Development Philosophy

This project prioritises learning, experimentation and independent implementation.

Development primarily involves understanding technical concepts, discussing possible designs, implementing functionality, reviewing source code and observing practical application behaviour.

Automated testing, documentation and architectural refinement are used when they provide meaningful educational or practical value rather than as mandatory development procedures.

The objective is to develop a deeper understanding of cybersecurity and software engineering while enjoying the process of building the system.