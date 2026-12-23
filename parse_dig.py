# -*- coding: utf-8 -*-
"""
parse_dig.py
Парсит текстовый вывод команды `dig`, снятый на стороне жертвы ДО инцидента
(в доверенный момент) или на эталонном хосте, и строит baseline.json —
"ожидаемое" разрешение для каждого домена, с которым detector.py будет
сравнивать фактически наблюдаемые ответы.

Пример входного файла (вывод `dig bank.lab. @10.10.0.1`):

    ;; ANSWER SECTION:
    bank.lab.          300     IN      A       10.10.0.5
    ;; SERVER: 10.10.0.1#53(10.10.0.1)

Запуск:
    python3 parse_dig.py capture/victim_dig_output.txt logs/baseline.json
"""

import argparse
import json
import re

ANSWER_RE = re.compile(
    r"^(?P<name>\S+)\s+(?P<ttl>\d+)\s+IN\s+A\s+(?P<ip>\d+\.\d+\.\d+\.\d+)", re.MULTILINE
)
SERVER_RE = re.compile(r";;\s*SERVER:\s*([\d.]+)")


def parse_dig_text(text: str):
    """Разбирает один или несколько склеенных выводов dig."""
    baseline = {}
    for block in re.split(r"(?=<<>> DiG)", text):
        server = SERVER_RE.search(block)
        for m in ANSWER_RE.finditer(block):
            name = m.group("name").lower().rstrip(".") + "."
            entry = baseline.setdefault(name, {"ips": [], "ttls": [], "server_ip": None})
            entry["ips"].append(m.group("ip"))
            entry["ttls"].append(int(m.group("ttl")))
            if server:
                entry["server_ip"] = server.group(1)
    return baseline


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dig_output_path")
    ap.add_argument("out_json")
    args = ap.parse_args()

    with open(args.dig_output_path, "r", encoding="utf-8") as f:
        text = f.read()

    baseline = parse_dig_text(text)
    # свёртка к итоговой эталонной записи: самый частый IP + статистика TTL
    final = {}
    for domain, data in baseline.items():
        ips = data["ips"]
        most_common_ip = max(set(ips), key=ips.count)
        ttls = data["ttls"]
        mean_ttl = sum(ttls) / len(ttls)
        final[domain] = {
            "expected_ip": most_common_ip,
            "expected_ips": sorted(set(ips)),
            "expected_server_ip": data["server_ip"],
            "ttl_mean": mean_ttl,
            "ttl_values": ttls,
        }

    with open(args.out_json, "w", encoding="utf-8") as f:
        json.dump(final, f, ensure_ascii=False, indent=2)
    print(f"[parse_dig] эталон построен для {len(final)} доменов -> {args.out_json}")


if __name__ == "__main__":
    main()
