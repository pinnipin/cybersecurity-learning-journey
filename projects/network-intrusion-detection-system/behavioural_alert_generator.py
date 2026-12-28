from math import isfinite
from models import AnomalyEvaluationResult, BehaviouralAnomalyEvidence, BehaviouralAlert
from config import BehaviouralAlertConfig

class BehaviouralAlertGenerator:
    def __init__(self, config: BehaviouralAlertConfig) -> None:
        self._validate_config(config)
        self._high_severity_ratio = config.high_severity_ratio

    def _validate_config(self, config: BehaviouralAlertConfig) -> None:
        if not isinstance(config, BehaviouralAlertConfig):
            raise TypeError("Input config is not a valid BehaviouralAlertConfig object")
        if type(config.high_severity_ratio) not in (int, float):
            raise TypeError("Input high severity ratio is not a valid integer or float")
        if type(config.high_severity_ratio) == float and not isfinite(config.high_severity_ratio):
            raise ValueError("Input high severity ratio is not finite")
        if config.high_severity_ratio <= 1.0:
            raise ValueError("Input high severity ratio is not greater than 1")

    def _calculate_anomaly_magnitude(self, evaluation: AnomalyEvaluationResult) -> float:
        severity_ratios = []
        for metric_result in evaluation.metric_results:
            if metric_result.is_anomalous:
                severity_ratio = abs(metric_result.deviation) / metric_result.threshold
                severity_ratios.append(severity_ratio)
        if not severity_ratios:
            raise ValueError("No anomalous metrics found in evaluation")
        return max(severity_ratios)

    def _determine_severity(self, magnitude: float) -> str:
        if magnitude < self._high_severity_ratio:
            return "MEDIUM"
        return "HIGH"

    def _generate_message(self, evaluation: AnomalyEvaluationResult, magnitude: float) -> str:
        metrics = evaluation.metric_results
        total_metrics = len(metrics)
        anomalous_metrics = [metric.metric_name for metric in metrics if metric.is_anomalous]
        message = f"Behavioural anomaly detected for source IP {evaluation.src_ip}. Anomalous metrics ({len(anomalous_metrics)}/{total_metrics}): {', '.join(anomalous_metrics)}. Maximum anomaly magnitude: {magnitude:.2f}x threshold."
        return message

    def generate_alert(self, evidence: BehaviouralAnomalyEvidence) -> BehaviouralAlert:
        magnitude = self._calculate_anomaly_magnitude(evidence.anomaly_evaluation)
        severity = self._determine_severity(magnitude)
        message = self._generate_message(evidence.anomaly_evaluation, magnitude)
        return BehaviouralAlert(
            alert_id=None,
            rule_id="BEHAVIOURAL_ANOMALY",
            record_ids=list(evidence.record_ids),
            severity=severity,
            first_seen=evidence.first_seen,
            message=message,
            anomaly_evaluation=evidence.anomaly_evaluation,
            anomaly_magnitude=magnitude
        )