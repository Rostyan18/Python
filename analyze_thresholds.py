"""Сравнение порогов детектора на размеченных событиях DNS."""

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def load_events(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames:
            raise ValueError("Пустой CSV-файл")
        missing = {"label", "posterior", "variant"} - set(reader.fieldnames)
        if missing:
            raise ValueError("Нет столбцов: " + ", ".join(sorted(missing)))

        events = []
        for row in reader:
            label = row["label"]
            if not label:
                raise ValueError(f"Строка {reader.line_num}: для анализа нужны метки label")
            if label not in {"0", "1", "0.0", "1.0"}:
                raise ValueError(f"Строка {reader.line_num}: метка должна быть 0 или 1")
            try:
                score = probability(row["posterior"])
            except ValueError as exc:
                raise ValueError(f"Строка {reader.line_num}: неверный posterior") from exc
            events.append((int(float(label)), score, row["variant"] or "Без сценария"))
        if not events:
            raise ValueError("В CSV нет событий")
        return events


def evaluate(events, threshold):
    counts = Counter()
    errors = Counter()
    for actual, score, variant in events:
        predicted = int(score >= threshold)
        counts[actual, predicted] += 1
        if actual != predicted:
            errors[actual, variant] += 1
    return counts, errors


def probability(value):
    if value is None:
        raise ValueError("Отсутствует значение")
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
    try:
        events = load_events(reports / "events_scored.csv")
        thresholds = args.thresholds
        if thresholds is None:
            metrics = json.loads((reports / "metrics.json").read_text(encoding="utf-8"))
            thresholds = [probability(metrics["threshold_used"])]
    except (OSError, ValueError, KeyError, TypeError, csv.Error) as exc:
        parser.error(str(exc))

    print("Порог | Верные обычные | Ложные тревоги | Пропуски | Найденные подмены")
    for threshold in thresholds:
        counts, errors = evaluate(events, threshold)
        print(f"{threshold} | {counts[0, 0]} | {counts[0, 1]} | {counts[1, 0]} | {counts[1, 1]}")
        for (actual, variant), count in sorted(errors.items()):
            kind = "Ложные тревоги" if actual == 0 else "Пропуски"
            print(f"  {kind} — {variant}: {count}")


if __name__ == "__main__":
    main()
