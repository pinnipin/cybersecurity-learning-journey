from collections import deque, Counter
from datetime import datetime
from models import BehaviouralWindowEntry

class BehaviouralWindow:
    def __init__(self) -> None:
        self._entries: deque[BehaviouralWindowEntry] = deque()
        self._destination_counts: Counter[str] = Counter()
        self._bytes_sent: int = 0
        self._bytes_received: int = 0
        self._packet_count: int = 0
        self._ioc_match_count: int = 0

    @property
    def connection_count(self) -> int:
        return len(self._entries)

    @property
    def destination_count(self) -> int:
        return len(self._destination_counts)

    @property
    def bytes_sent(self) -> int:
        return self._bytes_sent

    @property
    def bytes_received(self) -> int:
        return self._bytes_received

    @property
    def packet_count(self) -> int:
        return self._packet_count

    @property
    def window_contaminated(self) -> bool:
        return self._ioc_match_count > 0

    @property
    def earliest_timestamp(self) -> datetime | None:
        if not self._entries:
            return None
        return self._entries[0].timestamp

    def append(self, entry: BehaviouralWindowEntry) -> None:
        self._entries.append(entry)
        self._destination_counts[entry.dst_ip] += 1
        self._bytes_sent += entry.bytes_sent
        self._bytes_received += entry.bytes_received
        self._packet_count += entry.packet_count
        if entry.ioc_matched:
            self._ioc_match_count += 1

    def _remove_oldest(self) -> None:
        entry = self._entries.popleft()
        self._destination_counts[entry.dst_ip] -= 1
        if self._destination_counts[entry.dst_ip] == 0:
            del self._destination_counts[entry.dst_ip]
        self._bytes_sent -= entry.bytes_sent
        self._bytes_received -= entry.bytes_received
        self._packet_count -= entry.packet_count
        if entry.ioc_matched:
            self._ioc_match_count -= 1

    def evict_expired(self, boundary: datetime) -> None:
        while len(self._entries) > 0 and self._entries[0].timestamp < boundary:
            self._remove_oldest()

    def get_record_ids(self) -> tuple[str, ...]:
        return tuple(entry.record_id for entry in self._entries)