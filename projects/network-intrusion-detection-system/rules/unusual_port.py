from rules.base import DetectionRule
from models import Record, Alert

class UnusualPortRule(DetectionRule):
    def __init__(self, common_tcp_ports: set[int], common_udp_ports: set[int]) -> None:
        self._validate_set(common_tcp_ports)
        self._common_tcp = common_tcp_ports.copy()
        self._validate_set(common_udp_ports)
        self._common_udp = common_udp_ports.copy()

    @property
    def rule_id(self) -> str:
        return "UNUSUAL_DST_PORT"

    @property
    def rule_name(self) -> str:
        return "Unusual destination port detected"

    def detect(self, records: list[Record]) -> list[Alert]:
        alerts = []
        for record in records:
            if record.connection is not None:
                if record.connection.protocol == "ICMP":
                    continue
                elif record.connection.protocol == "TCP":
                    if record.connection.dst_port is None:
                        continue
                    if record.connection.dst_port not in self._common_tcp:
                        alert = Alert(None, self.rule_id, [record.record_id], "LOW", record.connection.timestamp, f"Unusual TCP destination port {record.connection.dst_port}")
                        alerts.append(alert)
                elif record.connection.protocol == "UDP":
                    if record.connection.dst_port is None:
                        continue
                    if record.connection.dst_port not in self._common_udp:
                        alert = Alert(None, self.rule_id, [record.record_id], "LOW", record.connection.timestamp, f"Unusual UDP destination port {record.connection.dst_port}")
                        alerts.append(alert)
        return alerts

    @staticmethod
    def _validate_set(set_: set[int]) -> None:
        if type(set_) != set:
            raise TypeError("Input parameter is not a set")
        for port in set_:
            if type(port) != int:
                raise TypeError("Input port is not an integer")
            if not 0 <= port <= 65535:
                raise ValueError("Input port is out of valid port range")