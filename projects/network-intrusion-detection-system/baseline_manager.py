from behavioural_profile import BehaviouralProfile
from behavioural_validator import validate_source_ip, validate_observation, validate_ioc_context
from models import BehaviouralObservation, IOCContext, ObservationProcessingResult, AnomalyEvaluationResult
from anomaly_evaluator import AnomalyEvaluator

class BaselineManager:
    def __init__(self, anomaly_evaluator: AnomalyEvaluator, min_observations: int = 30, ioc_learning_policy: str = "FAIL_OPEN") -> None:
        if not isinstance(anomaly_evaluator, AnomalyEvaluator):
            raise TypeError("Input anomaly evaluator is not a valid AnomalyEvaluator object")
        if type(min_observations) != int:
            raise TypeError("Input min_observations is not a valid integer")
        if min_observations <= 0:
            raise ValueError("Input min_observations is not positive")
        if type(ioc_learning_policy) != str:
            raise TypeError("Input IOC learning policy is not a valid string")
        if ioc_learning_policy not in ("FAIL_OPEN", "FAIL_CLOSED", "CONFIGURATION_AWARE"):
            raise ValueError("Input IOC learning policy is not recognised")
        self._anomaly_evaluator = anomaly_evaluator
        self._min_observations = min_observations
        self._ioc_learning_policy = ioc_learning_policy
        self._profiles: dict[str, BehaviouralProfile] = dict()

    @property
    def min_observations(self) -> int:
        return self._min_observations

    @property
    def ioc_learning_policy(self) -> str:
        return self._ioc_learning_policy

    def get_profile(self, src_ip: str) -> BehaviouralProfile | None:
        validate_source_ip(src_ip)
        return self._profiles.get(src_ip)
    
    def get_readiness(self, src_ip: str) -> str:
        profile = self.get_profile(src_ip)
        if profile is None:
            return "UNINITIALISED"
        if profile.observation_count >= self._min_observations:
            return "READY"
        return "LEARNING"

    def is_ready(self, src_ip: str) -> bool:
        return self.get_readiness(src_ip) == "READY"

    def _update_profile(self, observation: BehaviouralObservation) -> None:
        profile = self.get_profile(observation.src_ip)
        if profile is not None:
            profile.update(observation)
            return
        new_profile = BehaviouralProfile(observation.src_ip)
        new_profile.update(observation)
        self._profiles[observation.src_ip] = new_profile

    def _get_ioc_rejection_reason(self, context: IOCContext) -> str | None:
        if context.execution_status == "SUCCESSFUL":
            if context.window_contaminated:
                return "IOC_MATCH"
            return
        if self._ioc_learning_policy == "FAIL_OPEN":
            return
        if context.execution_status == "FAILED":
            return "IOC_FAILED"
        if self._ioc_learning_policy == "FAIL_CLOSED":
            return "IOC_DISABLED"

    def _evaluate_observation(self, observation: BehaviouralObservation) -> AnomalyEvaluationResult | None:
        if not self.is_ready(observation.src_ip):
            return None
        profile = self.get_profile(observation.src_ip)
        result = self._anomaly_evaluator.evaluate(observation, profile)
        return result

    def process_observation(self, observation: BehaviouralObservation, context: IOCContext) -> ObservationProcessingResult:
        validate_observation(observation)
        validate_ioc_context(context)
        rejection_reasons: list[str] = []
        readiness = self.get_readiness(observation.src_ip)
        rejection_reason = self._get_ioc_rejection_reason(context)
        if rejection_reason is not None:
            rejection_reasons.append(rejection_reason)
        eval_result = self._evaluate_observation(observation)
        if eval_result is not None and eval_result.is_anomalous:
            rejection_reasons.append("ANOMALY_DETECTED")
        if len(rejection_reasons) == 0:
            self._update_profile(observation)
            accepted = True
        else:
            accepted = False
        final_readiness = self.get_readiness(observation.src_ip)
        return ObservationProcessingResult(
            src_ip=observation.src_ip,
            timestamp=observation.timestamp,
            readiness_before=readiness,
            readiness_after=final_readiness,
            learning_accepted=accepted,
            rejection_reasons=tuple(rejection_reasons),
            ioc_context=context,
            anomaly_evaluation=eval_result
        )