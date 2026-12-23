# -*- coding: utf-8 -*-
"""
build_baseline.py
Альтернатива parse_dig.py для платформ без `dig` (в первую очередь Windows):
опрашивает доверенный DNS-сервер стенда напрямую N раз на каждый домен и
строит baseline.json со статистикой TTL — тем же форматом, который ожидает
detector.py.

Запуск (сервер lab_trusted_server.py должен уже работать):
    python3 build_baseline.py logs/baseline.json bank.lab. mail.lab. portal.lab. --n 20
"""

import argparse
import json
import socket
import time

from dnslib import DNSRecord, QTYPE

from dns_common import TRUSTED_SERVER_IP, TRUSTED_SERVER_PORT


def query_once(domain: str, sock: socket.socket, timeout: float = 1.0):
    q = DNSRecord.question(domain, qtype="A")
    sock.settimeout(timeout)
    sock.sendto(q.pack(), (TRUSTED_SERVER_IP, TRUSTED_SERVER_PORT))
    try:
        data, addr = sock.recvfrom(4096)
    except socket.timeout:
        return None, None
    resp = DNSRecord.parse(data)
    for rr in resp.rr:
        if QTYPE[rr.rtype] == "A":
            return str(rr.rdata), rr.ttl
    return None, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_json")
    ap.add_argument("domains", nargs="+")
    ap.add_argument("--n", type=int, default=20, help="число опросов на домен")
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    baseline = {}

    for domain in args.domains:
        if not domain.endswith("."):
            domain += "."
        ips, ttls = [], []
        for _ in range(args.n):
            ip, ttl = query_once(domain, sock)
            if ip is not None:
                ips.append(ip)
                ttls.append(ttl)
            time.sleep(0.05)

        if not ips:
            print(f"[build_baseline] {domain}: сервер не ответил, пропуск")
            continue

        expected_ip = max(set(ips), key=ips.count)
        baseline[domain] = {
            "expected_ip": expected_ip,
            "expected_server_ip": TRUSTED_SERVER_IP,
            "ttl_mean": sum(ttls) / len(ttls),
            "ttl_values": ttls,
        }
        print(f"[build_baseline] {domain}: {expected_ip}, "
              f"ttl_mean={baseline[domain]['ttl_mean']:.1f} ({len(ttls)} набл.)")

    with open(args.out_json, "w", encoding="utf-8") as f:
        json.dump(baseline, f, ensure_ascii=False, indent=2)
    print(f"[build_baseline] -> {args.out_json}")


if __name__ == "__main__":
    main()
