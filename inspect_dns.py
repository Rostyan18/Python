"""Поиск DNS-ответов по домену в журнале events_scored.csv."""

import argparse
import csv
from pathlib import Path


def normalize_domain(name):
    return name.strip().removesuffix(".").casefold()


def find_responses(path, domain, query_txid=None):
    name = normalize_domain(domain)
    if not name:
        raise ValueError("Укажите доменное имя")

    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        required = {"domain", "query_txid", "txid", "expected_ip", "obs_ip", "obs_ttl", "ts"}
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError("Нет столбцов: " + ", ".join(sorted(missing)))

        matches = []
        for row in reader:
            if normalize_domain(row["domain"] or "") != name:
                continue
            if query_txid is not None and row["query_txid"] != str(query_txid):
                continue
            if any(row[column] is None for column in required):
                raise ValueError(f"Неполная запись в строке {reader.line_num}")
            matches.append(row)
    return sorted(matches, key=lambda row: float(row["ts"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain", help="Имя домена, например bank.lab")
    parser.add_argument("--txid", type=int, help="Идентификатор исходного запроса")
    parser.add_argument("--reports", type=Path, default=Path("demo/reports_pcap"),
                        help="Папка с отчётами, по умолчанию demo/reports_pcap")
    args = parser.parse_args()
    if args.txid is not None and not 0 <= args.txid <= 65535:
        parser.error("TXID должен быть от 0 до 65535")

    try:
        rows = find_responses(args.reports / "events_scored.csv", args.domain, args.txid)
    except (OSError, ValueError, csv.Error) as exc:
        parser.error(str(exc))

    if not rows:
        print("Ответы по заданным условиям не найдены.")
        return

    print(f"Домен: {normalize_domain(args.domain)}. Ответов: {len(rows)}")
    print("Время Unix | TXID запроса | TXID ответа | Ожидаемый IP | Полученный IP | TTL, с")
    for row in rows:
        print(f"{row['ts']} | {row['query_txid']} | {row['txid']} | "
              f"{row['expected_ip']} | {row['obs_ip']} | {row['obs_ttl']}")


if __name__ == "__main__":
    main()
