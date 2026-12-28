from models import Record, DetectionResult, BehaviouralExecutionResult, BehaviouralDetectionFailure, ObservationProcessingResult, BehaviouralAnomalyEvidence
from behavioural_initialiser import BehaviouralInitialisationResult
from ioc_context_builder import extract_ioc_matched_record_ids, determine_ioc_execution_status, build_ioc_context

def execute_behavioural_detection(records: list[Record], detection_result: DetectionResult, initialisation_result: BehaviouralInitialisationResult) -> BehaviouralExecutionResult:
    if initialisation_result.status in ("DISABLED", "FAILED"):
        return BehaviouralExecutionResult(
            status=initialisation_result.status,
            observation_results=tuple(),
            eligible_record_count=detection_result.eligible_record_count,
            failure=initialisation_result.failure,
            anomaly_evidence=tuple()
        )
    measurement_generator = initialisation_result.measurement_generator
    baseline_manager = initialisation_result.baseline_manager
    results: list[ObservationProcessingResult] = []
    anomaly_evidence: list[BehaviouralAnomalyEvidence] = []
    try:
        ioc_matched_records = extract_ioc_matched_record_ids(alerts=detection_result.alerts)
        ioc_execution_status = determine_ioc_execution_status(result=detection_result)
        for record in records:
            if record.record_id in ioc_matched_records:
                ioc_membership = True
            else:
                ioc_membership = False
            measurement = measurement_generator.process_connection(connection=record.connection, ioc_matched=ioc_membership, record_id=record.record_id)
            ioc_context = build_ioc_context(execution_status=ioc_execution_status, window_contaminated=measurement.window_contaminated)
            result = baseline_manager.process_observation(observation=measurement.observation, context=ioc_context)
            if result.anomaly_evaluation is not None:
                if result.anomaly_evaluation.is_anomalous:
                    evidence = measurement_generator.get_window_record_ids(record.connection.src_ip)
                    first_seen = measurement_generator.get_window_earliest_timestamp(record.connection.src_ip)
                    anomaly_evidence.append(BehaviouralAnomalyEvidence(anomaly_evaluation=result.anomaly_evaluation, record_ids=evidence, first_seen=first_seen))
            results.append(result)
        status = "COMPLETED"
    except Exception as e:
        failure = BehaviouralDetectionFailure(exception_type=type(e).__name__, message=str(e), stage="EXECUTION")
        if len(results) == 0:
            status = "FAILED"
        else:
            status = "PARTIAL"
        return BehaviouralExecutionResult(
            status=status,
            observation_results=tuple(results),
            eligible_record_count=detection_result.eligible_record_count,
            failure=failure,
            anomaly_evidence=tuple(anomaly_evidence)
        )
    return BehaviouralExecutionResult(
        status=status,
        observation_results=tuple(results),
        eligible_record_count=detection_result.eligible_record_count,
        failure=None,
        anomaly_evidence=tuple(anomaly_evidence)
    )