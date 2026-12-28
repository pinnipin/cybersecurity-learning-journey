from datetime import datetime, timedelta
from collections import defaultdict
from math import isfinite
from behavioural_window import BehaviouralWindow
from models import BehaviouralObservation, BehaviouralWindowEntry, BehaviouralMeasurementResult, NetworkConnection

class BehaviouralMeasurementGenerator:
    def __init__(self, window_seconds: int | float) -> None:
        if type(window_seconds) not in (int, float):
            raise TypeError("Input window seconds is not a valid integer or float")
        if type(window_seconds) == float and not isfinite(window_seconds):
            raise ValueError("Input window seconds is not finite")
        if window_seconds <= 0:
            raise ValueError("Input window seconds is not positive")
        try:
            self._window_duration = timedelta(seconds=window_seconds)
        except OverflowError:
            raise ValueError("Input window seconds exceeds timedelta range")
        if self._window_duration == timedelta(0):
            raise ValueError("Converted window duration rounds to 0")
        self._windows: defaultdict[str, BehaviouralWindow] = defaultdict(BehaviouralWindow)

    def _create_observation(self, src_ip: str, timestamp: datetime, window: BehaviouralWindow) -> BehaviouralObservation:
        return BehaviouralObservation(
            src_ip=src_ip,
            timestamp=timestamp,
            connection_count=window.connection_count,
            destination_count=window.destination_count,
            bytes_sent=window.bytes_sent,
            bytes_received=window.bytes_received,
            packet_count=window.packet_count
        )

    def _create_window_entry(self, connection: NetworkConnection, ioc_matched: bool, record_id: str) -> BehaviouralWindowEntry:
        return BehaviouralWindowEntry(
            timestamp=connection.timestamp,
            dst_ip=connection.dst_ip,
            packet_count=connection.packet_count,
            bytes_sent=connection.bytes_sent,
            bytes_received=connection.bytes_received,
            ioc_matched=ioc_matched,
            record_id=record_id
        )

    def process_connection(self, connection: NetworkConnection, ioc_matched: bool, record_id: str) -> BehaviouralMeasurementResult:
        boundary = connection.timestamp - self._window_duration
        window = self._windows[connection.src_ip]
        window.evict_expired(boundary)
        window_entry = self._create_window_entry(connection, ioc_matched, record_id)
        window.append(window_entry)
        observation = self._create_observation(connection.src_ip, connection.timestamp, window)
        return BehaviouralMeasurementResult(observation=observation, window_contaminated=window.window_contaminated)

    def get_window_record_ids(self, src_ip: str) -> tuple[str, ...]:
        if src_ip not in self._windows:
            raise KeyError(f"No window exists for source IP {src_ip}")
        evidence = self._windows[src_ip].get_record_ids()
        return evidence

    def get_window_earliest_timestamp(self, src_ip: str) -> datetime:
        if src_ip not in self._windows:
            raise KeyError(f"No window exists for source IP {src_ip}")
        timestamp = self._windows[src_ip].earliest_timestamp
        if timestamp is None:
            raise ValueError(f"Window for source IP {src_ip} is empty")
        return timestamp