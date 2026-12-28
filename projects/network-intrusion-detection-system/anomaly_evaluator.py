from copy import deepcopy
from math import isfinite
from models import MetricAnomalyConfig, BehaviouralAnomalyConfig, MetricAnomalyResult, BehaviouralObservation, AnomalyEvaluationResult
from behavioural_profile import BehaviouralProfile
from behavioural_validator import validate_observation
from statistical_summary import StatisticalSummary


class AnomalyEvaluator:
    def __init__(self, config: BehaviouralAnomalyConfig) -> None:
        self._validate_config(config)
        self._config = deepcopy(config)

    def _validate_metric_config(self, config: MetricAnomalyConfig) -> None:
        if not isinstance(config, MetricAnomalyConfig):
            raise TypeError("Input config is not a valid MetricAnomalyConfig object")
        for field in ("z_score_threshold", "relative_deviation_threshold", "absolute_deviation_threshold"):
            value = getattr(config, field)
            if type(value) not in (int, float):
                raise TypeError(f"Input {field} is not a valid integer or float")
            if type(value) == float and not isfinite(value):
                raise ValueError(f"Input {field} is not finite")
            if value <= 0:
                raise ValueError(f"Input {field} is not positive")
        if type(config.direction) != str:
            raise TypeError("Input direction is not a valid string")
        if config.direction not in ("UPPER", "LOWER", "BOTH"):
            raise ValueError("Input direction is not recognised")
        if type(config.standard_deviation_floor) not in (int, float):
            raise TypeError("Input standard deviation floor is not a valid integer or float")
        if type(config.standard_deviation_floor) == float and not isfinite(config.standard_deviation_floor):
            raise ValueError("Input standard deviation floor is not finite")
        if config.standard_deviation_floor < 0:
            raise ValueError("Input standard deviation floor is negative")

    def _validate_config(self, config: BehaviouralAnomalyConfig) -> None:
        if not isinstance(config, BehaviouralAnomalyConfig):
            raise TypeError("Input config is not a valid BehaviouralAnomalyConfig object")
        for metric in ("connection_count", "destination_count", "bytes_sent", "bytes_received", "packet_count"):
            metric_config = getattr(config, metric)
            self._validate_metric_config(metric_config)

    def _calculate_deviation(self, observed_value: int, mean: float, standard_deviation: float, config: MetricAnomalyConfig) -> tuple[str, float, int | float, int | float | None]:
        if standard_deviation > 0:
            effective_standard_deviation = max(config.standard_deviation_floor, standard_deviation)
            return ("Z_SCORE", (observed_value - mean) / effective_standard_deviation, config.z_score_threshold, effective_standard_deviation)
        if mean > 0:
            return ("RELATIVE_DEVIATION", (observed_value - mean) / mean, config.relative_deviation_threshold, None)
        return ("ABSOLUTE_DEVIATION", (observed_value - mean), config.absolute_deviation_threshold, None)

    def _is_anomalous(self, deviation: float, threshold: int | float, direction: str) -> bool:
        if direction == "UPPER":
            return deviation >= threshold
        if direction == "LOWER":
            return deviation <= -threshold
        return abs(deviation) >= threshold

    def _evaluate_metric(self, metric_name: str, observed_value: int, summary: StatisticalSummary, config: MetricAnomalyConfig) -> MetricAnomalyResult:
        mean = summary.mean
        standard_deviation = summary.standard_deviation
        method, deviation, threshold, effective_standard_deviation = self._calculate_deviation(observed_value, mean, standard_deviation, config)
        anomalous = self._is_anomalous(deviation, threshold, config.direction)
        return MetricAnomalyResult(
            metric_name=metric_name,
            observed_value=observed_value,
            baseline_mean=mean,
            baseline_standard_deviation=standard_deviation,
            method=method,
            deviation=deviation,
            threshold=threshold,
            direction=config.direction,
            is_anomalous=anomalous,
            effective_standard_deviation=effective_standard_deviation
        )

    def _validate_evaluation_inputs(self, observation: BehaviouralObservation, profile: BehaviouralProfile) -> None:
        validate_observation(observation)
        if not isinstance(profile, BehaviouralProfile):
            raise TypeError("Input is not a valid BehaviouralProfile object")
        if observation.src_ip != profile.src_ip:
            raise ValueError("Observation and profile source IPs do not match")
        if profile.observation_count == 0:
            raise ValueError("Profile observation count is 0")

    def evaluate(self, observation: BehaviouralObservation, profile: BehaviouralProfile) -> AnomalyEvaluationResult:
        self._validate_evaluation_inputs(observation, profile)
        metric_results = []
        for measurement in ("connection_count", "destination_count", "bytes_sent", "bytes_received", "packet_count"):
            metric_result = self._evaluate_metric(measurement, getattr(observation, measurement), getattr(profile, measurement), getattr(self._config, measurement))
            metric_results.append(metric_result)
        return AnomalyEvaluationResult(
            src_ip=observation.src_ip,
            timestamp=observation.timestamp,
            metric_results=tuple(metric_results)
        )