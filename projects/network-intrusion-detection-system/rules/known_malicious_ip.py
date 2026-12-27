import warnings
from ipaddress import ip_address

from rules.base import DetectionRule
from models import Record, Alert

class KnownMaliciousIPRule(DetectionRule):
    def __init__(self, malicious_ips: set[str]) -> None:
        if type(malicious_ips) != set:
            raise TypeError("Malicious IPs is not a set")
        self._malicious_ips = set()
        for ip in malicious_ips:
            if type(ip) != str:
                warnings.warn(f"Malicious IP {ip} is not a string", UserWarning)
                continue
            try:
                normalised = str(ip_address(ip))
            except ValueError:
                warnings.warn(f"Malicious IP {ip} is not a valid IP address", UserWarning)
            else:
                self._malicious_ips.add(normalised)
        if len(self._malicious_ips) == 0:
            raise ValueError("No valid malicious IPs supplied")

    @property
    def rule_id(self) -> str:
        return "KNOWN_MALICIOUS_IP"

    @property
    def rule_name(self) -> str:
        return "Known malicious IP detected"

    def detect(self, records: list[Record]) -> list[Alert]:
        alerts = []
        for record in records:
            conn = record.connection
            if conn is None:
                continue
            if conn.src_ip in self._malicious_ips:
                alerts.append(Alert(None, self.rule_id, [record.record_id], "HIGH", conn.timestamp, f"Threat intelligence match: source IP {conn.src_ip}"))
            if conn.dst_ip in self._malicious_ips:
                alerts.append(Alert(None, self.rule_id, [record.record_id], "HIGH", conn.timestamp, f"Threat intelligence match: destination IP {conn.dst_ip}"))
        return alerts