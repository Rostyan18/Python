# -*- coding: utf-8 -*-
"""Синтетические размеченные журналы: отдельные обучающий и тестовый наборы.

Есть и трудные случаи, чтобы метрики не были тривиальными:
  * stealth_lan - подмена, где сервер, порт, TXID и TTL верны, а IP из LAN;
  * миграция    - ЛЕГИТИМНАЯ смена IP домена (источник ложных срабатываний).

    python3 synthetic_dataset.py logs
"""
import argparse
import json
import os
import random

from dns_common import LAB_DOMAIN_ZONE, TRUSTED_SERVER_IP, TRUSTED_SERVER_PORT, ATTACKER_IP

VARIANTS = ["classic", "wrong_server", "port_mismatch", "txid_guess_fail",
            "new_ip_normal_ttl", "stealth_lan"]


def make_baseline(rng):
    return {d: {"expected_ip": ip, "expected_ips": [ip],
                "expected_server_ip": TRUSTED_SERVER_IP, "ttl_mean": 300.0,
                "ttl_values": [300 + rng.randint(-5, 5) for _ in range(30)]}
            for d, ip in LAB_DOMAIN_ZONE.items()}


def event(rng, ts, domain, ip, ttl, label, variant):
    port = rng.randint(20000, 60000)
    txid = rng.randint(0, 65535)
    e = {"ts": ts, "domain": domain, "query_txid": txid, "txid": txid,
         "query_src_ip": "127.0.0.1", "query_src_port": port, "resp_dst_port": port,
         "query_dst_port": TRUSTED_SERVER_PORT, "resp_src_port": TRUSTED_SERVER_PORT,
         "resp_src_ip": TRUSTED_SERVER_IP, "rcode": 0,
         "answers": [{"ip": ip, "ttl": ttl}], "label": label, "variant": variant}
    if variant == "wrong_server":
        e["resp_src_ip"] = "203.0.113.66"
    elif variant == "port_mismatch":
        e["resp_dst_port"] = port + 1
    elif variant == "txid_guess_fail":
        e["txid"] = (txid + rng.randint(1, 65000)) % 65536
    return e


def make_events(seed, n_legit=600, n_spoof=72):
    rng = random.Random(seed)
    domains = list(LAB_DOMAIN_ZONE)
    ts = 1_700_000_000.0
    events = []

    def legit():
        d = rng.choice(domains)
        ip, variant = LAB_DOMAIN_ZONE[d], "legit"
        if len(events) > 200 and rng.random() < 0.01:
            ip, variant = ip.replace("10.10.0.", "10.10.1."), "legit_migration"
        return event(rng, ts, d, ip, 300 + rng.randint(-8, 8), 0, variant)

    def spoof(i):
        variant = VARIANTS[i % len(VARIANTS)]
        ip, ttl = ATTACKER_IP, 86400
        if variant == "new_ip_normal_ttl":
            ip, ttl = "198.51.100.23", 300
        elif variant == "stealth_lan":
            ip, ttl = "192.168.1.66", 300
        return event(rng, ts, rng.choice(domains), ip, ttl, 1, variant)

    per_burst = n_spoof // 3
    made = 0
    for burst in range(3):                      # чистый участок -> вспышка атаки
        for _ in range(n_legit // 3):
            ts += rng.uniform(0.2, 3.0)
            events.append(legit())
        for i in range(per_burst):
            ts += rng.uniform(0.2, 3.0)
            events.append(spoof(made))
            made += 1
            if i % 3 == 0:                      # фоновый трафик во время атаки
                ts += rng.uniform(0.2, 1.0)
                events.append(legit())
    return events


def write_jsonl(path, rows):
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("outdir", nargs="?", default="logs")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)
    with open(os.path.join(args.outdir, "baseline.json"), "w", encoding="utf-8") as f:
        json.dump(make_baseline(random.Random(0)), f, indent=2)
    write_jsonl(os.path.join(args.outdir, "train.jsonl"), make_events(1))
    write_jsonl(os.path.join(args.outdir, "test.jsonl"), make_events(2))
    print(f"[synthetic] baseline.json, train.jsonl, test.jsonl -> {args.outdir}/")


if __name__ == "__main__":
    main()
