from math import isfinite
from copy import deepcopy
from config import FindingPriorityConfig
from models import CorrelatedFinding, BehaviouralAlert, Alert

class FindingPrioritiser:
    def __init__(self, config: FindingPriorityConfig) -> None:
        self._validate_config(config)
        self._config = deepcopy(config)
        self._max_raw_score = self._calculate_max_raw_score()

    def _validate_severity_scores(self, severity_scores: dict[str, int | float]) -> None:
        if type(severity_scores) != dict:
            raise TypeError("Severity scores are not stored in a dictionary")
        if severity_scores.keys() != {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ValueError("Severity score keys do not match recognised severities")
        for score in severity_scores.values():
            if type(score) not in (int, float):
                raise TypeError("Severity score is not a valid integer or float")
            if type(score) == float and not isfinite(score):
                raise ValueError("Severity score is not finite")
            if score < 0:
                raise ValueError("Severity score is negative")
        if not severity_scores["LOW"] < severity_scores["MEDIUM"] < severity_scores["HIGH"] < severity_scores["CRITICAL"]:
            raise ValueError("Severity scores do not increase strictly with severity")

    def _validate_numerical_value(self, parameter_name: str, numerical_value: int | float, minimum: int | float, maximum: int | float | None=None, inclusive: bool=True) -> None:
        if type(numerical_value) not in (int, float):
            raise TypeError(f"Input {parameter_name} is not a valid integer or float")
        if type(numerical_value) == float and not isfinite(numerical_value):
            raise ValueError(f"Input {parameter_name} is not finite")
        if inclusive:
            if numerical_value < minimum:
                raise ValueError(f"Input {parameter_name} is less than {minimum}")
            if maximum is not None and numerical_value > maximum:
                raise ValueError(f"Input {parameter_name} is greater than {maximum}")
        else:
            if numerical_value <= minimum:
                raise ValueError(f"Input {parameter_name} is not greater than {minimum}")
            if maximum is not None and numerical_value >= maximum:
                raise ValueError(f"Input {parameter_name} is not less than {maximum}")
    
    def _validate_config(self, config: FindingPriorityConfig) -> None:
        if not isinstance(config, FindingPriorityConfig):
            raise TypeError("Input config is not a valid FindingPriorityConfig object")
        self._validate_severity_scores(config.severity_scores)
        for parameter_name in ("diversity_bonus_per_rule", "max_diversity_bonus", "ioc_presence_bonus", "anomaly_magnitude_threshold", "anomaly_magnitude_bonus", "max_repetition_bonus", "repetition_decay_factor"):
            numerical_value = getattr(config, parameter_name)
            if parameter_name == "anomaly_magnitude_threshold":
                minimum = 1
            else:
                minimum = 0
            if parameter_name == "repetition_decay_factor":
                maximum = 1
            else:
                maximum = None
            if parameter_name in {"anomaly_magnitude_threshold", "repetition_decay_factor"}:
                inclusive = False
            else:
                inclusive = True
            self._validate_numerical_value(parameter_name=parameter_name, numerical_value=numerical_value, minimum=minimum, maximum=maximum, inclusive=inclusive)

    def _calculate_max_raw_score(self) -> float:
        config = self._config
        try:
            max_raw_score = float(max(config.severity_scores.values()) + config.max_diversity_bonus + config.ioc_presence_bonus + config.anomaly_magnitude_bonus + config.max_repetition_bonus)
        except OverflowError as e:
            raise ValueError("Max raw score is not finite") from e
        if not isfinite(max_raw_score):
            raise ValueError("Max raw score is not finite")
        if max_raw_score <= 0:
            raise ValueError("Max raw score is not positive")
        return max_raw_score

    def _determine_severity(self, finding: CorrelatedFinding) -> str:
        severity_mapping = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        return max((alert.severity for alert in finding.alerts), key=lambda severity: severity_mapping[severity])

    def _calculate_base_score(self, severity: str) -> int | float:
        return self._config.severity_scores[severity]

    def _calculate_diversity_bonus(self, finding: CorrelatedFinding) -> int | float:
        return min(self._config.max_diversity_bonus, self._config.diversity_bonus_per_rule * (len(finding.rule_ids) - 1))

    def _calculate_ioc_bonus(self, finding: CorrelatedFinding) -> int | float:
        if "KNOWN_MALICIOUS_IP" in finding.rule_ids:
            return self._config.ioc_presence_bonus
        return 0

    def _calculate_anomaly_magnitude_bonus(self, finding: CorrelatedFinding) -> int | float:
        if any(alert.anomaly_magnitude >= self._config.anomaly_magnitude_threshold for alert in finding.alerts if isinstance(alert, BehaviouralAlert)):
            return self._config.anomaly_magnitude_bonus
        return 0

    def _calculate_repetition_bonus(self, finding: CorrelatedFinding) -> float:
        repetitions = finding.alert_count - len(finding.rule_ids)
        bonus = self._config.max_repetition_bonus * (1 - self._config.repetition_decay_factor ** repetitions)
        return bonus

    def _calculate_raw_score(self, finding: CorrelatedFinding, severity: str) -> float:
        return self._calculate_base_score(severity) + self._calculate_diversity_bonus(finding) + self._calculate_ioc_bonus(finding) + self._calculate_anomaly_magnitude_bonus(finding) + self._calculate_repetition_bonus(finding)

    def _normalise_score(self, raw_score: float) -> float:
        return raw_score / self._max_raw_score * 100

    def _validate_finding(self, finding: CorrelatedFinding) -> None:
        if not isinstance(finding, CorrelatedFinding):
            raise TypeError("Input finding is not a valid CorrelatedFinding object")
        if type(finding.alerts) != tuple:
            raise TypeError("Member alerts are not stored in a tuple")
        if len(finding.alerts) == 0:
            raise ValueError("Input finding has no member alerts")
        for alert in finding.alerts:
            if not isinstance(alert, Alert):
                raise TypeError("Member alert is not a valid Alert object")
            if type(alert.severity) != str:
                raise TypeError("Member alert's severity is not a valid string")
            if alert.severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                raise ValueError("Member alert severity is not recognised")
            if type(alert.rule_id) != str:
                raise TypeError("Member alert's rule ID is not a valid string")
            if alert.rule_id.strip() == "":
                raise ValueError("Member alert has empty or whitespace-only rule ID")
            if isinstance(alert, BehaviouralAlert):
                self._validate_numerical_value(parameter_name="anomaly magnitude", numerical_value=alert.anomaly_magnitude, minimum=1, maximum=None, inclusive=True)

    def assess_finding(self, finding: CorrelatedFinding) -> None:
        self._validate_finding(finding)
        severity = self._determine_severity(finding)
        raw_score = self._calculate_raw_score(finding, severity)
        normalised_score = self._normalise_score(raw_score)
        if type(normalised_score) == float and not isfinite(normalised_score):
            raise ValueError("Normalised score is not finite")
        if not 0 - 1e-9 <= normalised_score <= 100 + 1e-9:
            raise ValueError("Normalised score is not within valid range")
        normalised_score = max(min(normalised_score, 100.0), 0.0)
        finding.severity = severity
        finding.priority_score = normalised_score