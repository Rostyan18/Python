# -*- coding: utf-8 -*-
"""
lab_victim.py
Клиент "жертвы": посылает A-запросы к доверенному серверу стенда и в течение
короткого окна слушает UDP-порт, записывая КАЖДЫЙ пришедший ответ — включая
те, чей Transaction ID НЕ совпадает с отправленным запросом. Настоящий
DNS-резолвер такой ответ молча отбросил бы, но для детектора это ценный
сигнал: неудачная попытка подбора TXID атакующим всё равно видна в журнале
и помечается отдельным признаком txid_mismatch в detector.py. Если в сети
одновременно работает lab_spoofer.py, жертва может получить несколько
ответов на один запрос (легитимный + один или несколько поддельных) — все
они сохраняются в logs/victim_observed.jsonl.

Требует: dnslib (pip install dnslib).

Запуск:
    python3 lab_victim.py bank.lab. mail.lab. portal.lab. --rounds 20
"""

import argparse
import random
import socket
import time

from dnslib import DNSRecord, QTYPE

from dns_common import TRUSTED_SERVER_IP, TRUSTED_SERVER_PORT, append_jsonl, now

OBSERVED_LOG = "logs/victim_observed.jsonl"
QUERY_LOG = "logs/victim_queries.jsonl"
WINDOW_SEC = 1.0


def query_once(domain: str, sock: socket.socket, port: int):
    txid = random.randint(0, 65535)
    q = DNSRecord.question(domain, qtype="A")
    q.header.id = txid
    sock.sendto(q.pack(), (TRUSTED_SERVER_IP, TRUSTED_SERVER_PORT))

    append_jsonl(QUERY_LOG, {"ts": now(), "domain": domain, "txid": txid,
                             "src_port": port, "server_ip": TRUSTED_SERVER_IP,
                             "server_port": TRUSTED_SERVER_PORT})

    deadline = time.time() + WINDOW_SEC
    received = []
    while time.time() < deadline:
        sock.settimeout(max(0.01, deadline - time.time()))
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            break
        try:
            resp = DNSRecord.parse(data)
        except Exception:
            continue  # не DNS-пакет вообще — пропускаем, сравнивать нечего

        # ВАЖНО: раньше здесь стояло "if resp.header.id != txid: continue",
        # что молча отбрасывало любой ответ с неверным TXID — ровно как
        # сделал бы настоящий резолвер, но тогда детектор никогда не видел
        # неудачные попытки подмены. Теперь журналируем ЛЮБОЙ ответ,
        # пришедший в окно ожидания на наш запрос по этому домену, и
        # отдельно сохраняем TXID из запроса (query_txid) и TXID из
        # ответа (txid) — detector.py сам решит, совпадают они или нет.
        answers = []
        for rr in resp.rr:
            if QTYPE[rr.rtype] == "A":
                answers.append({"ip": str(rr.rdata), "ttl": rr.ttl})
        record = {
            "ts": now(),
            "domain": domain,
            "query_txid": txid,          # TXID, который МЫ отправили
            "txid": resp.header.id,      # TXID, который реально пришёл в ответе
            "query_src_ip": "127.0.0.1",
            "query_src_port": port,
            "resp_src_ip": addr[0],
            "resp_dst_port": port,
            "query_dst_port": TRUSTED_SERVER_PORT,
            "resp_src_port": addr[1],
            "rcode": resp.header.rcode,
            "answers": answers,
            "server_tag": "unknown",
            "label": None,
        }
        received.append(record)
        append_jsonl(OBSERVED_LOG, record)
    return received


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("domains", nargs="+")
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--interval", type=float, default=0.5)
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    print(f"[victim] локальный порт {port}")

    for i in range(args.rounds):
        domain = random.choice(args.domains)
        results = query_once(domain, sock, port)
        for r in results:
            print(f"[victim] {domain} -> {[a['ip'] for a in r['answers']]} "
                  f"(from {r['resp_src_ip']})")
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
