"""Сравнение порогов детектора на размеченных событиях DNS."""

import csv
import json
from collections import Counter
from pathlib import Path


def load_events(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def evaluate(events, threshold):
    counts = Counter()
    for event in events:
        actual = int(event["label"])
        predicted = int(float(event["posterior"]) >= threshold)
        counts[actual, predicted] += 1
    return counts


def main():
    reports = Path("demo/reports")
    events = load_events(reports / "events_scored.csv")
    metrics = json.loads((reports / "metrics.json").read_text(encoding="utf-8"))
    threshold = metrics["threshold_used"]
    counts = evaluate(events, threshold)
    print(f"Порог: {threshold:.6g}")
    print(f"Обычные ответы: {counts[0, 0]}, ложные тревоги: {counts[0, 1]}")
    print(f"Пропуски: {counts[1, 0]}, обнаруженные подмены: {counts[1, 1]}")


if __name__ == "__main__":
    main()
