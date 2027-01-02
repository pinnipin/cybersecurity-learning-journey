from dataclasses import dataclass, field
from models import BehaviouralAnomalyConfig

@dataclass
class UnusualPortConfig:
    common_tcp_ports: set[int]
    common_udp_ports: set[int]

@dataclass
class HighConnectionFrequencyConfig:
    connection_threshold: int
    window_seconds: int | float
    cooldown_seconds: int | float

@dataclass
class DestinationDiversityConfig:
    diversity_threshold: int
    window_seconds: int | float
    cooldown_seconds: int | float

@dataclass
class KnownMaliciousIPConfig:
    malicious_ips: set[str]

@dataclass
class BehaviouralAlertConfig:
    high_severity_ratio: int | float = 2.0

@dataclass
class BehaviouralDetectionConfig:
    enabled: bool = True
    window_seconds: int | float = 10
    min_observations: int = 30
    ioc_learning_policy: str = "CONFIGURATION_AWARE"
    anomaly: BehaviouralAnomalyConfig = field(default_factory=BehaviouralAnomalyConfig)
    alert: BehaviouralAlertConfig = field(default_factory=BehaviouralAlertConfig)

@dataclass
class FindingPriorityConfig:
    severity_scores: dict[str, int | float] = field(default_factory=lambda: {"LOW": 20, "MEDIUM": 40, "HIGH": 60, "CRITICAL": 80})
    diversity_bonus_per_rule: int | float = 5
    max_diversity_bonus: int | float = 20
    ioc_presence_bonus: int | float = 15
    anomaly_magnitude_threshold: int | float = 5.0
    anomaly_magnitude_bonus: int | float = 10
    max_repetition_bonus: int | float = 5
    repetition_decay_factor: int | float = 0.5

@dataclass
class CorrelationConfig:
    enabled: bool = True
    priority: FindingPriorityConfig = field(default_factory=FindingPriorityConfig)
    organisation_enabled: bool = True

@dataclass
class NIDSConfig:
    data_file_path: str
    enabled_rules: set[str]
    unusual_port: UnusualPortConfig = field(default_factory=lambda: UnusualPortConfig(common_tcp_ports={22, 80, 443, 8000, 8080}, common_udp_ports={53}))
    show_alert_details: bool = False
    high_connection_frequency: HighConnectionFrequencyConfig = field(default_factory=lambda: HighConnectionFrequencyConfig(connection_threshold=5, window_seconds=5, cooldown_seconds=5))
    destination_diversity: DestinationDiversityConfig = field(default_factory=lambda: DestinationDiversityConfig(diversity_threshold=5, window_seconds=5, cooldown_seconds=5))
    known_malicious_ip: KnownMaliciousIPConfig = field(default_factory=lambda: KnownMaliciousIPConfig(malicious_ips={"203.0.113.99"}))
    behavioural_detection: BehaviouralDetectionConfig = field(default_factory=BehaviouralDetectionConfig)
    correlation: CorrelationConfig = field(default_factory=CorrelationConfig)
    show_finding_details: bool = False

def get_default_config() -> NIDSConfig:
    config = NIDSConfig(data_file_path="data/network_traffic_v2.csv", enabled_rules={"UNUSUAL_DST_PORT", "HIGH_CONNECTION_FREQUENCY", "DESTINATION_DIVERSITY", "KNOWN_MALICIOUS_IP"})
    return config