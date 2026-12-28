from math import isfinite, sqrt

class StatisticalSummary:
    def __init__(self):
        self._count = 0
        self._mean = None
        self._m2 = 0.0
        self._minimum = None
        self._maximum = None

    @property
    def count(self) -> int:
        return self._count

    @property
    def mean(self) -> float | None:
        return self._mean

    @property
    def minimum(self) -> int | float | None:
        return self._minimum

    @property
    def maximum(self) -> int | float | None:
        return self._maximum

    @property
    def m2(self) -> float | None:
        return self._m2

    @property
    def variance(self) -> float | None:
        if self._count == 0:
            return None
        return self._m2 / self._count

    @property
    def standard_deviation(self) -> float | None:
        if self._count == 0:
            return None
        return sqrt(self.variance)

    def update(self, observation: int | float) -> None:
        if type(observation) not in (int, float):
            raise TypeError(f"Input observation {observation} is not a valid integer or float")
        if type(observation) == float and not isfinite(observation):
            raise ValueError(f"Input observation {observation} is not finite")
        if self._count == 0:
            self._count = 1
            self._mean = observation
            self._minimum = observation
            self._maximum = observation
            return
        self._count += 1
        d = observation - self._mean
        self._mean = self._mean + (d / self._count)
        d2 = observation - self._mean
        self._m2 = self._m2 + (d * d2)
        self._minimum = min(self._minimum, observation)
        self._maximum = max(self._maximum, observation)