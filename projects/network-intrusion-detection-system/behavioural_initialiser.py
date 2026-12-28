from dataclasses import dataclass
from behavioural_measurement_generator import BehaviouralMeasurementGenerator
from behavioural_alert_generator import BehaviouralAlertGenerator
from baseline_manager import BaselineManager
from anomaly_evaluator import AnomalyEvaluator
from models import BehaviouralDetectionFailure
from config import BehaviouralDetectionConfig

@dataclass(frozen=True)
class BehaviouralInitialisationResult:
    status: str
    measurement_generator: BehaviouralMeasurementGenerator | None
    baseline_manager: BaselineManager | None
    failure: BehaviouralDetectionFailure | None
    alert_generator: BehaviouralAlertGenerator | None

def initialise_behavioural_detection(config: BehaviouralDetectionConfig) -> BehaviouralInitialisationResult:
    try:
        if not isinstance(config, BehaviouralDetectionConfig):
            raise TypeError("Input config is not a valid BehaviouralDetectionConfig object")
        if type(config.enabled) != bool:
            raise TypeError("config.enabled is not a valid boolean")
        if not config.enabled:
            return BehaviouralInitialisationResult(status="DISABLED", measurement_generator=None, baseline_manager=None, failure=None, alert_generator=None)
        measurement_generator = BehaviouralMeasurementGenerator(window_seconds=config.window_seconds)
        evaluator = AnomalyEvaluator(config=config.anomaly)
        baseline_manager = BaselineManager(anomaly_evaluator=evaluator, min_observations=config.min_observations, ioc_learning_policy=config.ioc_learning_policy)
        alert_generator = BehaviouralAlertGenerator(config=config.alert)
    except Exception as e:
        failure = BehaviouralDetectionFailure(exception_type=type(e).__name__, message=str(e), stage="INITIALISATION")
        return BehaviouralInitialisationResult(status="FAILED", measurement_generator=None, baseline_manager=None, failure=failure, alert_generator=None)
    return BehaviouralInitialisationResult(status="SUCCESSFUL", measurement_generator=measurement_generator, baseline_manager=baseline_manager, failure=None, alert_generator=alert_generator)