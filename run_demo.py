# -*- coding: utf-8 -*-
"""Полный прогон без root и сети:  python3 run_demo.py [каталог]"""
import os
import subprocess
import sys

from dns_common import LAB_DOMAIN_ZONE

out = sys.argv[1] if len(sys.argv) > 1 else "out"
logs, rep, rep_pcap, cap = (os.path.join(out, n) for n in
                            ("logs", "reports", "reports_pcap", "capture"))
for d in (logs, cap):
    os.makedirs(d, exist_ok=True)


def run(*cmd):
    print(">", " ".join(cmd), flush=True)
    subprocess.run([sys.executable, *cmd], check=True)


# СМОДЕЛИРОВАННЫЙ эталон для сети из pcap (сервер 10.10.0.1). Не вывод настоящего dig.
dig = os.path.join(cap, "victim_dig_output.SAMPLE.txt")
with open(dig, "w", encoding="utf-8") as f:
    f.write("; СМОДЕЛИРОВАНО для pcap-сценария, это не вывод настоящей команды dig\n")
    for name, ip in LAB_DOMAIN_ZONE.items():
        f.write(f"; <<>> DiG SAMPLE <<>> {name}\n;; ANSWER SECTION:\n"
                f"{name}\t300\tIN\tA\t{ip}\n;; SERVER: 10.10.0.1#53(10.10.0.1)\n")

base, train = os.path.join(logs, "baseline.json"), os.path.join(logs, "train.jsonl")
base_pcap = os.path.join(logs, "baseline_pcap.json")
pcap = os.path.join(cap, "traffic.pcap")
events = os.path.join(logs, "pcap_events.jsonl")

run("synthetic_dataset.py", logs)
run("detector.py", "--baseline", base, "--train", train,
    "--events", os.path.join(logs, "test.jsonl"), "--outdir", rep)
run("plot_results.py", "--reports", rep)
run("make_synthetic_pcap.py", pcap)
run("parse_dig.py", dig, base_pcap)
run("pcap_to_jsonl.py", pcap, events)
run("detector.py", "--baseline", base_pcap, "--train", train, "--train-baseline", base,
    "--events", events, "--outdir", rep_pcap)
