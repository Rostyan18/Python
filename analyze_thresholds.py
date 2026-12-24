"""Сравнение порогов детектора на размеченных событиях DNS."""

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def load_events(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def evaluate(events, threshold):
    counts = Counter()
    errors = Counter()
    for event in events:
        actual = int(event["label"])
        predicted = int(float(event["posterior"]) >= threshold)
        counts[actual, predicted] += 1
        if actual != predicted:
            errors[actual, event["variant"]] += 1
    return counts, errors


def probability(value):
    number = float(value)
    if not 0 <= number <= 1:
        raise ValueError("Ожидается число от 0 до 1")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, default=Path("demo/reports"),
                        help="Каталог с отчётами. По умолчанию demo/reports.")
    parser.add_argument("--thresholds", nargs="+", type=probability,
                        help="Пороги от 0 до 1. По умолчанию используется порог из metrics.json.")
    args = parser.parse_args()
    reports = args.reports
    events = load_events(reports / "events_scored.csv")
    thresholds = args.thresholds
    if thresholds is None:
        metrics = json.loads((reports / "metrics.json").read_text(encoding="utf-8"))
        thresholds = [probability(metrics["threshold_used"])]

    print("Порог | Верные обычные | Ложные тревоги | Пропуски | Найденные подмены")
    for threshold in thresholds:
        counts, errors = evaluate(events, threshold)
        print(f"{threshold} | {counts[0, 0]} | {counts[0, 1]} | {counts[1, 0]} | {counts[1, 1]}")
        for (actual, variant), count in sorted(errors.items()):
            kind = "Ложные тревоги" if actual == 0 else "Пропуски"
            print(f"  {kind} — {variant}: {count}")


if __name__ == "__main__":
    main()
