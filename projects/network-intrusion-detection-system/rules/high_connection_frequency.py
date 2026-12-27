from models import Record, Alert
from rules.base import DetectionRule
from collections import deque, defaultdict
from datetime import timedelta
import math

class HighConnectionFrequencyRule(DetectionRule):
    def __init__(self, connection_threshold: int, window_seconds: int | float, cooldown_seconds: int | float) -> None:
        if connection_threshold is None or window_seconds is None or cooldown_seconds is None:
            raise TypeError("Input value is None")
        if type(connection_threshold) != int:
            raise TypeError("Connection threshold is not an integer")
        if type(window_seconds) not in (int, float):
            raise TypeError("Window seconds is not an integer or float")
        if type(cooldown_seconds) not in (int, float):
            raise TypeError("Cooldown seconds is not an integer or float")
        self._validate_value(connection_threshold, "connection_threshold")
        self._validate_value(window_seconds, "window_seconds")
        self._validate_value(cooldown_seconds, "cooldown_seconds", allow_zero=True)
        self._connection_threshold = connection_threshold
        self._window_seconds = window_seconds
        self._cooldown_seconds = cooldown_seconds
        
    @property
    def rule_id(self) -> str:
        return "HIGH_CONNECTION_FREQUENCY"

    @property
    def rule_name(self) -> str:
        return "High connection frequency detected"

    def detect(self, records: list[Record]) -> list[Alert]:
        if len(records) == 0:
            return []
        alerts = []
        last_alerts = dict()
        observations = defaultdict(deque)
        for record in records:
            conn = record.connection
            if conn is None:
                continue
            end = conn.timestamp
            start = end - timedelta(seconds=self._window_seconds)
            src_observations = observations[conn.src_ip]           
            src_observations.append((end, record.record_id))
            while len(src_observations) > 0 and src_observations[0][0] < start:
                src_observations.popleft()
            if len(src_observations) >= self._connection_threshold:
                if conn.src_ip not in last_alerts or src_observations[-1][0] - last_alerts[conn.src_ip] >= timedelta(seconds=self._cooldown_seconds):
                    alert = Alert(alert_id=None, 
                                  rule_id=self.rule_id, 
                                  record_ids=[observation[1] for observation in src_observations], 
                                  severity="MEDIUM",
                                  first_seen=src_observations[0][0], 
                                  message=f"High connection frequency detected from {conn.src_ip}")
                    alerts.append(alert)
                    last_alerts[conn.src_ip] = src_observations[-1][0]
        return alerts

    @staticmethod
    def _validate_value(val: int | float, parameter_name: str, allow_zero: bool = False) -> None:
        if type(val) == float and not math.isfinite(val):
            raise ValueError(f"Value for parameter {parameter_name} is not a finite value")
        if val < 0:
            raise ValueError(f"Value for parameter {parameter_name} is negative")
        if val == 0 and not allow_zero:
            raise ValueError(f"Value for parameter {parameter_name} is 0")