# -*- coding: utf-8 -*-
"""
dns_common.py
Общие утилиты для учебного стенда "Обнаружение подмены ответов DNS".

Формат одного события разрешения имени (JSONL, одна строка = один ответ,
полученный наблюдателем/жертвой):

{
  "ts": 1700000000.123,          # время получения ответа (unix time)
  "domain": "example.lab.",      # запрошенное имя (с точкой в конце, FQDN)
  "txid": 54321,                 # DNS Transaction ID из заголовка
  "query_src_ip": "127.0.0.1",   # IP жертвы (отправителя запроса)
  "query_src_port": 33333,       # исходный UDP-порт запроса жертвы
  "resp_src_ip": "127.0.0.1",    # IP, с которого реально пришёл ответ
  "resp_dst_port": 33333,        # порт назначения в ответе (должен = query_src_port)
  "rcode": 0,                    # код ответа DNS
  "answers": [{"ip": "10.0.0.5", "ttl": 300}, ...],
  "server_tag": "trusted"|"attacker"|"unknown",  # метка источника (известна в лабе)
  "label": 0 | 1 | null          # ground truth для синтетики: 1 = подделка, иначе null
}

Все скрипты пишут и читают события в этом формате, что позволяет детектору
(detector.py) работать одинаково и с живым перехватом (scapy/dnslib),
и с синтетическим набором данных, и с данными, извлечёнными из .pcap.
"""

import json
import os
import time
import threading

LOG_LOCK = threading.Lock()

def append_jsonl(path: str, record: dict) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with LOG_LOCK:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

def read_jsonl(path: str):
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            yield json.loads(line)

def now() -> float:
    return time.time()

# --- Параметры лабораторной сети (меняются под конкретный стенд) ---
LAB_DOMAIN_ZONE = {
    # имя (FQDN c точкой) -> легитимный IP, который должен возвращать доверенный сервер
    "bank.lab.":   "10.10.0.5",
    "mail.lab.":   "10.10.0.6",
    "portal.lab.": "10.10.0.7",
}

TRUSTED_SERVER_IP = "127.0.0.1"   # IP доверенного DNS-сервера стенда
TRUSTED_SERVER_PORT = 5353        # непривилегированный порт (вместо 53) для лабы
ATTACKER_IP = "6.6.6.6"           # IP, на который "подменяющий" перенаправляет жертву


def get_loopback_iface() -> str:
    """Кросс-платформенное имя loopback-интерфейса для scapy.sniff()/send().

    - Linux/macOS: интерфейс называется "lo" (Linux) или "lo0" (macOS).
    - Windows: live-перехват идёт через виртуальный адаптер Npcap,
      его имя надо искать в списке интерфейсов scapy (обычно содержит
      "Loopback"); Npcap нужно ставить с опцией
      "Support loopback traffic", иначе такого адаптера не будет вовсе.

    Используется только компонентами, которые реально перехватывают
    живой трафик (lab_spoofer.py). detector.py, lab_victim.py,
    lab_trusted_server.py от этой функции не зависят.
    """
    import platform
    system = platform.system()

    if system == "Linux":
        return "lo"
    if system == "Darwin":
        return "lo0"

    if system == "Windows":
        try:
            from scapy.all import get_if_list
        except ImportError:
            raise RuntimeError(
                "scapy не установлен — выполните: pip install scapy"
            )
        candidates = [i for i in get_if_list() if "loopback" in i.lower()
                      or "npcap loopback" in i.lower()]
        if candidates:
            return candidates[0]
        raise RuntimeError(
            "Не найден Npcap loopback-адаптер. Установите Npcap "
            "(https://npcap.com) с опцией 'Support loopback traffic' "
            "и запустите скрипт от имени администратора, либо укажите "
            "интерфейс вручную флагом --iface (см. вывод "
            "`python -c \"from scapy.all import get_if_list; "
            "print(get_if_list())\"`)."
        )

    raise RuntimeError(f"Неизвестная ОС: {system}, укажите интерфейс вручную через --iface")
