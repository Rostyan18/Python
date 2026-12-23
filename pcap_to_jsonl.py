# -*- coding: utf-8 -*-
"""Извлекает ответы DNS из записи трафика в JSONL.

Основной движок - Scapy. Запасной (stdlib) читает только классический pcap,
Ethernet + IPv4 + UDP, и нужен там, где Scapy не установлен.

    python3 pcap_to_jsonl.py capture/traffic.pcap logs/pcap_events.jsonl
"""
import argparse
import json
import os
import socket
import struct

MAX_PENDING_AGE_SEC = 5.0
DNS_PORTS = (53, 5353)


def _name(msg, i):
    """Имя из DNS-сообщения (с учётом сжатия) -> (имя, позиция после него)."""
    labels, end, jumps = [], None, 0
    while msg[i]:
        if msg[i] & 0xC0 == 0xC0:
            end = end or i + 2
            i = ((msg[i] & 0x3F) << 8) | msg[i + 1]
            jumps += 1
            if jumps > 20:
                raise ValueError("цикл в сжатии имени")
            continue
        labels.append(msg[i + 1:i + 1 + msg[i]].decode("ascii", "replace"))
        i += 1 + msg[i]
    return ".".join(labels).lower() + ".", end or i + 1


def read_stdlib(path):
    with open(path, "rb") as f:
        data = f.read()
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(data[:4])
    if not endian or struct.unpack(endian + "I", data[20:24])[0] != 1:
        raise ValueError("запасной движок читает только pcap с Ethernet; установите scapy")
    off = 24
    while off + 16 <= len(data):
        sec, usec, size, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        frame = data[off + 16:off + 16 + size]
        off += 16 + size
        try:
            if frame[12:14] != b"\x08\x00" or frame[23] != 17:
                continue
            udp = 14 + (frame[14] & 0x0F) * 4
            sport, dport = struct.unpack("!HH", frame[udp:udp + 4])
            if sport not in DNS_PORTS and dport not in DNS_PORTS:
                continue
            msg = frame[udp + 8:]
            txid, flags, qd, an = struct.unpack("!HHHH", msg[:8])
            if qd < 1:
                continue
            qname, i = _name(msg, 12)
            i += 4
            answers = []
            for _ in range(an):
                _, i = _name(msg, i)
                rtype, _, ttl, rdlen = struct.unpack("!HHIH", msg[i:i + 10])
                i += 10
                if rtype == 1 and rdlen == 4:
                    answers.append({"ip": socket.inet_ntoa(msg[i:i + 4]), "ttl": ttl})
                i += rdlen
        except (IndexError, ValueError, struct.error):
            continue                                   # повреждённый пакет
        yield dict(ts=sec + usec / 1e6, src=socket.inet_ntoa(frame[26:30]),
                   dst=socket.inet_ntoa(frame[30:34]), sport=sport, dport=dport,
                   qr=flags >> 15, rcode=flags & 15, txid=txid, qname=qname,
                   answers=answers)


def iter_rr(section, count):
    """Записи секции: в новых Scapy это список, в старых - цепочка слоёв."""
    if section is None:
        return
    if isinstance(section, list):
        yield from section
        return
    for _ in range(count):
        if not hasattr(section, "rrname"):
            return
        yield section
        section = section.payload


def read_scapy(path):
    from scapy.all import rdpcap, IP, UDP
    from scapy.layers.dns import DNS
    for pkt in rdpcap(path):
        if not (pkt.haslayer(IP) and pkt.haslayer(UDP) and pkt.haslayer(DNS)):
            continue
        dns = pkt[DNS]
        if not dns.qdcount:
            continue
        qd = dns.qd[0] if isinstance(dns.qd, list) else dns.qd
        answers = [{"ip": str(rr.rdata), "ttl": int(rr.ttl)}
                   for rr in iter_rr(dns.an, dns.ancount or 0) if rr.type == 1]
        yield dict(ts=float(pkt.time), src=pkt[IP].src, dst=pkt[IP].dst,
                   sport=pkt[UDP].sport, dport=pkt[UDP].dport, qr=dns.qr,
                   rcode=int(dns.rcode), txid=dns.id,
                   qname=qd.qname.decode().lower(), answers=answers)


def to_events(messages):
    """Сопоставляет ответы с запросами по (IP жертвы, порт, имя) - без TXID,
    чтобы ответ с неверным TXID не потерялся."""
    pending = {}
    for m in messages:
        if m["qr"] == 0:
            pending[(m["src"], m["sport"], m["qname"])] = m
            continue
        q = pending.get((m["dst"], m["dport"], m["qname"]))
        if q is None:
            # ответ на порт, с которого не спрашивали: ищем запрос того же имени
            same = [p for p in pending.values()
                    if p["src"] == m["dst"] and p["qname"] == m["qname"]]
            q = max(same, key=lambda p: p["ts"], default=None)
        if q is None or m["ts"] - q["ts"] > MAX_PENDING_AGE_SEC:
            continue
        yield {"ts": m["ts"], "domain": m["qname"], "query_txid": q["txid"],
               "txid": m["txid"], "query_src_ip": q["src"],
               "query_src_port": q["sport"], "query_dst_port": q["dport"],
               "resp_src_ip": m["src"], "resp_src_port": m["sport"],
               "resp_dst_port": m["dport"], "rcode": m["rcode"],
               "answers": m["answers"], "label": None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap_path")
    ap.add_argument("out_jsonl")
    ap.add_argument("--engine", choices=["auto", "scapy", "stdlib"], default="auto")
    args = ap.parse_args()
    engine = args.engine
    if engine == "auto":
        try:
            import scapy.all  # noqa: F401
            engine = "scapy"
        except ImportError:
            engine = "stdlib"
    reader = read_scapy if engine == "scapy" else read_stdlib
    events = list(to_events(reader(args.pcap_path)))
    os.makedirs(os.path.dirname(args.out_jsonl) or ".", exist_ok=True)
    with open(args.out_jsonl, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
    print(f"[pcap_to_jsonl] движок {engine}: ответов {len(events)} -> {args.out_jsonl}")


if __name__ == "__main__":
    main()
