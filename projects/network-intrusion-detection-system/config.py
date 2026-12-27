from dataclasses import dataclass, field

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
class NIDSConfig:
    data_file_path: str
    enabled_rules: set[str]
    unusual_port: UnusualPortConfig = field(default_factory=lambda: UnusualPortConfig(common_tcp_ports={22, 80, 443, 8000, 8080}, common_udp_ports={53}))
    show_alert_details: bool = False
    high_connection_frequency: HighConnectionFrequencyConfig = field(default_factory=lambda: HighConnectionFrequencyConfig(connection_threshold=5, window_seconds=5, cooldown_seconds=5))
    destination_diversity: DestinationDiversityConfig = field(default_factory=lambda: DestinationDiversityConfig(diversity_threshold=5, window_seconds=5, cooldown_seconds=5))
    known_malicious_ip: KnownMaliciousIPConfig = field(default_factory=lambda: KnownMaliciousIPConfig(malicious_ips=set()))

def get_default_config() -> NIDSConfig:
    config = NIDSConfig(data_file_path="data/network_traffic_v1.csv", enabled_rules={"UNUSUAL_DST_PORT"})
    return config