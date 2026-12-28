from ipaddress import ip_address
from models import BehaviouralObservation
from statistical_summary import StatisticalSummary
from behavioural_validator import validate_observation

class BehaviouralProfile:
    def __init__(self, src_ip: str) -> None:
        if type(src_ip) != str:
            raise TypeError(f"Source IP address {src_ip} is not a string")
        try:
            self._src_ip = str(ip_address(src_ip))
        except ValueError:
            raise ValueError(f"Source IP address {src_ip} is not a valid IP address")
        self._observation_count = 0
        self._connection_count = StatisticalSummary()
        self._destination_count = StatisticalSummary()
        self._bytes_sent = StatisticalSummary()
        self._bytes_received = StatisticalSummary()
        self._packet_count = StatisticalSummary()

    @property
    def src_ip(self) -> str:
        return self._src_ip

    @property
    def observation_count(self) -> int:
        return self._observation_count

    @property
    def connection_count(self) -> StatisticalSummary:
        return self._connection_count

    @property
    def destination_count(self) -> StatisticalSummary:
        return self._destination_count

    @property
    def bytes_sent(self) -> StatisticalSummary:
        return self._bytes_sent

    @property
    def bytes_received(self) -> StatisticalSummary:
        return self._bytes_received

    @property
    def packet_count(self) -> StatisticalSummary:
        return self._packet_count

    def _validate_observation(self, observation: BehaviouralObservation) -> None:
        validate_observation(observation)
        if observation.src_ip != self._src_ip:
            raise ValueError(f"Expected Source IP {self._src_ip}, received {observation.src_ip}")

    def update(self, observation: BehaviouralObservation) -> None:
        self._validate_observation(observation)
        self._connection_count.update(observation.connection_count)
        self._destination_count.update(observation.destination_count)
        self._bytes_received.update(observation.bytes_received)
        self._bytes_sent.update(observation.bytes_sent)
        self._packet_count.update(observation.packet_count)
        self._observation_count += 1