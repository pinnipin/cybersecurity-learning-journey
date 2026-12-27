from models import Alert, Record
from rules.base import DetectionRule
from collections import deque, Counter, defaultdict
from datetime import timedelta
import math

class DestinationDiversityRule(DetectionRule):
    def __init__(self, diversity_threshold: int, window_seconds: int | float, cooldown_seconds: int | float) -> None:
        if diversity_threshold is None or window_seconds is None or cooldown_seconds is None:
            raise TypeError("Input value is None")
        if type(diversity_threshold) != int:
            raise TypeError("Diversity threshold is not an integer")
        if type(window_seconds) not in (int, float):
            raise TypeError("Window seconds is not an integer or float")
        if type(cooldown_seconds) not in (int, float):
            raise TypeError("Cooldown seconds is not an integer or float")
        self._validate_value(diversity_threshold, "diversity_threshold")
        self._validate_value(window_seconds, "window_seconds")
        self._validate_value(cooldown_seconds, "cooldown_seconds", allow_zero=True)
        self._diversity_threshold = diversity_threshold
        self._window_seconds = window_seconds
        self._cooldown_seconds = cooldown_seconds
    
    @property
    def rule_id(self) -> str:
        return "DESTINATION_DIVERSITY"

    @property
    def rule_name(self) -> str:
        return "High destination diversity detected"

    def detect(self, records: list[Record]) -> list[Alert]:
        if len(records) == 0:
            return []
        alerts = []
        last_alerts = dict()
        observations = defaultdict(deque)
        counts = defaultdict(Counter)
        for record in records:
            conn = record.connection
            if conn is None:
                continue
            src_observations = observations[conn.src_ip]
            counter = counts[conn.src_ip]
            end = conn.timestamp
            start = end - timedelta(seconds=self._window_seconds)
            src_observations.append((end, conn.dst_ip, record.record_id))
            counter[conn.dst_ip] += 1
            while len(src_observations) > 0 and src_observations[0][0] < start:
                removed = src_observations.popleft()
                counter[removed[1]] -= 1
                if counter[removed[1]] == 0:
                    del counter[removed[1]]
            if len(counter) >= self._diversity_threshold:
                if conn.src_ip not in last_alerts or src_observations[-1][0] - last_alerts[conn.src_ip] >= timedelta(seconds=self._cooldown_seconds):
                    alert = Alert(alert_id=None,
                                  rule_id=self.rule_id,
                                  record_ids=[observation[2] for observation in src_observations],
                                  severity="MEDIUM",
                                  first_seen=src_observations[0][0],
                                  message=f"High destination diversity detected from {conn.src_ip}")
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