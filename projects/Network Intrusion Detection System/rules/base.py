from abc import ABC, abstractmethod
from models import Record, Alert

class DetectionRule(ABC):
    """All detection rules assume input records are pre-sorted in chronological order and validated"""

    @property
    @abstractmethod
    def rule_id(self) -> str:
        pass

    @property
    @abstractmethod
    def rule_name(self) -> str:
        pass

    @abstractmethod
    def detect(self, records: list[Record]) -> list[Alert]:
        pass