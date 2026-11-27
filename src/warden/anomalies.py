"""Conservative response-metric highlights for structured fuzzing output."""

from __future__ import annotations

from collections import Counter, deque
from statistics import median

FIELDS = ("status", "length", "words", "lines")


class SSWLR:
    def __init__(self):
        self.history: deque[dict[str, int | float]] = deque(maxlen=100)

    def observe(self, record: dict) -> list[str]:
        current: dict[str, int | float] = {}
        for field in FIELDS:
            value = record.get(field)
            if type(value) is int and value >= 0:
                current[field] = value
        duration = record.get("duration")
        if type(duration) in {int, float} and duration >= 0:
            current["duration"] = float(duration)
        anomalies = []
        if len(self.history) >= 10:
            for field in FIELDS:
                values = [row[field] for row in self.history if field in row]
                if len(values) < 10 or field not in current:
                    continue
                baseline, frequency = Counter(values).most_common(1)[0]
                if frequency < 0.8 * len(values):
                    continue
                if field == "status":
                    changed = current[field] != baseline
                else:
                    changed = abs(current[field] - baseline) > max(10, baseline * 0.5)
                if changed:
                    anomalies.append(field)
            values = [row["duration"] for row in self.history if "duration" in row]
            if len(values) >= 10 and "duration" in current:
                baseline = median(values)
                if baseline > 0 and current["duration"] > baseline * 4:
                    anomalies.append("response_time")
        self.history.append(current)
        return anomalies
