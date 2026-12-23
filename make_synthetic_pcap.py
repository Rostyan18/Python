# -*- coding: utf-8 -*-
"""
make_synthetic_pcap.py
Собирает валидный файл записи сетевого трафика (.pcap) с DNS-пакетами
"с нуля" — без реального перехвата, без scapy, без root/admin-прав.

Пакеты конструируются вручную на уровне байт (Ethernet/IP/UDP/DNS) и
записываются в стандартном формате libpcap, который открывается в
Wireshark, tcpdump -r и scapy.rdpcap() как обычная запись живого трафика.

Сценарий внутри файла:
  1) N легитимных циклов запрос/ответ для каждого домена (сервер отвечает
     верно, с тем же TXID, что был в запросе).
  2) Затем M "подменённых" ответов: тот же TXID и то же имя, что и у
     последнего запроса жертвы, но IP — адрес атакующего, TTL завышен,
     ответ помечен как пришедший с другого (поддельного) IP-адреса
     источника — в точности то, что делает lab_spoofer.py в реальном
     времени, только здесь результат сразу "упакован" в pcap.

Это даёт детерминированный, воспроизводимый артефакт "файл записи
сетевого трафика с пакетами протокола DNS" для сдачи/CI, без
необходимости поднимать живой стенд с правами root/administrator.

Запуск:
    python3 make_synthetic_pcap.py capture/traffic.pcap \
        --domains bank.lab. mail.lab. portal.lab. \
        --n-legit-per-domain 5 --n-spoof-per-domain 3
"""

import argparse
import random
import socket
import struct
import time

# ---------------------------------------------------------------------
# Параметры сети стенда (согласованы с dns_common.py)
# ---------------------------------------------------------------------
TRUSTED_SERVER_IP = "10.10.0.1"
VICTIM_IP = "10.10.0.50"
ATTACKER_SPOOFED_SRC_IP = "10.10.0.1"   # атакующий ПОДДЕЛЫВАЕТ IP доверенного сервера
ATTACKER_REAL_DST_IP = "6.6.6.6"        # куда в итоге указывает поддельная A-запись
LEGIT_PORT = 53
FAKE_ETH_SRC = bytes.fromhex("aaaaaaaaaaaa")
FAKE_ETH_DST = bytes.fromhex("bbbbbbbbbbbb")


# ---------------------------------------------------------------------
# Низкоуровневая сборка DNS-сообщения (wire format, без внешних библиотек)
# ---------------------------------------------------------------------
def encode_qname(domain: str) -> bytes:
    out = b""
    for label in domain.strip(".").split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def build_dns_query(txid: int, qname: str) -> bytes:
    flags = 0x0100  # RD=1, остальное 0 (стандартный рекурсивный запрос)
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    question = encode_qname(qname) + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def build_dns_response(txid: int, qname: str, ip: str, ttl: int, rcode: int = 0) -> bytes:
    flags = 0x8180 | (rcode & 0x0F)  # QR=1, RD=1, RA=1, RCODE=rcode
    header = struct.pack("!HHHHHH", txid, flags, 1, 1, 0, 0)
    question = encode_qname(qname) + struct.pack("!HH", 1, 1)
    # имя в ответе — указатель (0xC0 0x0C) на имя из вопроса, экономит место
    # и так делают реальные DNS-серверы
    answer = (
        b"\xc0\x0c"
        + struct.pack("!HH", 1, 1)      # TYPE=A, CLASS=IN
        + struct.pack("!I", ttl)
        + struct.pack("!H", 4)           # RDLENGTH
        + socket.inet_aton(ip)
    )
    return header + question + answer


# ---------------------------------------------------------------------
# Сборка UDP/IPv4/Ethernet вокруг готового DNS-сообщения
# ---------------------------------------------------------------------
def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4_udp_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                           payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    udp_header = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)  # checksum=0 (допустимо для IPv4)
    udp_packet = udp_header + payload

    total_len = 20 + len(udp_packet)
    ip_header_wo_checksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0, 0, 64, 17, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    checksum = ip_checksum(ip_header_wo_checksum)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0, 0, 64, 17, checksum,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return ip_header + udp_packet


def build_ethernet_frame(ip_packet: bytes) -> bytes:
    return FAKE_ETH_DST + FAKE_ETH_SRC + struct.pack("!H", 0x0800) + ip_packet


# ---------------------------------------------------------------------
# Запись файла в формате libpcap (classic pcap, не pcapng).
# Используем little-endian порядок байт (стандарт для magic 0xA1B2C3D4,
# как пишут tcpdump/Wireshark на x86) — одинаково и в глобальном
# заголовке, и в заголовке каждой записи.
# ---------------------------------------------------------------------
def build_pcap_global_header() -> bytes:
    return struct.pack(
        "<IHHiIII",
        0xA1B2C3D4,  # magic number
        2, 4,        # version major, minor
        0, 0,        # thiszone, sigfigs
        65535,       # snaplen
        1,           # network = 1 (DLT_EN10MB, Ethernet)
    )


def pcap_record(ts: float, frame: bytes) -> bytes:
    sec = int(ts)
    usec = int((ts - sec) * 1_000_000)
    return struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_pcap")
    ap.add_argument("--domains", nargs="+", default=["bank.lab.", "mail.lab.", "portal.lab."])
    ap.add_argument("--legit-ip-map", nargs="*", default=None,
                     help="пары domain=ip для легитимных ответов; по умолчанию 10.10.0.5/.6/.7...")
    ap.add_argument("--n-legit-per-domain", type=int, default=5)
    ap.add_argument("--n-spoof-per-domain", type=int, default=3)
    ap.add_argument("--n-txid-fail-per-domain", type=int, default=2,
                     help="неудачные попытки подбора TXID (признак txid_mismatch)")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    random.seed(args.seed)

    legit_ip = {}
    if args.legit_ip_map:
        for pair in args.legit_ip_map:
            d, ip = pair.split("=")
            legit_ip[d] = ip
    else:
        for i, d in enumerate(args.domains, start=5):
            legit_ip[d] = f"10.10.0.{i}"

    global_header = build_pcap_global_header()
    records = []
    ts = time.time() - 300.0  # "запись началась 5 минут назад"

    def add(ts_, src_ip, dst_ip, src_port, dst_port, dns_bytes):
        udp_ip_pkt = build_ipv4_udp_packet(src_ip, dst_ip, src_port, dst_port, dns_bytes)
        frame = build_ethernet_frame(udp_ip_pkt)
        records.append(pcap_record(ts_, frame))

    # --- фаза 1: легитимные обмены ---
    for domain in args.domains:
        for _ in range(args.n_legit_per_domain):
            txid = random.randint(0, 65535)
            victim_port = random.randint(20000, 60000)
            ts += random.uniform(0.3, 2.0)
            add(ts, VICTIM_IP, TRUSTED_SERVER_IP, victim_port, LEGIT_PORT,
                build_dns_query(txid, domain))
            ts += 0.01  # ответ почти сразу
            add(ts, TRUSTED_SERVER_IP, VICTIM_IP, LEGIT_PORT, victim_port,
                build_dns_response(txid, domain, legit_ip[domain], ttl=300))

    # --- фаза 2: подмена (вспышка атаки) ---
    for domain in args.domains:
        for _ in range(args.n_spoof_per_domain):
            txid = random.randint(0, 65535)
            victim_port = random.randint(20000, 60000)
            ts += random.uniform(0.3, 1.5)
            add(ts, VICTIM_IP, TRUSTED_SERVER_IP, victim_port, LEGIT_PORT,
                build_dns_query(txid, domain))
            # поддельный ответ "выигрывает гонку" — приходит первым, на 1 мс раньше
            ts += 0.002
            add(ts, ATTACKER_SPOOFED_SRC_IP, VICTIM_IP, LEGIT_PORT, victim_port,
                build_dns_response(txid, domain, ATTACKER_REAL_DST_IP, ttl=86400))
            # настоящий ответ сервера приходит чуть позже (уже бесполезно —
            # но в трафике он тоже есть, это реалистично для гонки)
            ts += 0.015
            add(ts, TRUSTED_SERVER_IP, VICTIM_IP, LEGIT_PORT, victim_port,
                build_dns_response(txid, domain, legit_ip[domain], ttl=300))

    # --- фаза 3: неудачные попытки подбора TXID (признак txid_mismatch) ---
    # Атакующий угадал исходный порт жертвы (или сеть не рандомизирует порт),
    # но НЕ угадал 16-битный Transaction ID — классическая ситуация до
    # внедрения рандомизации исходного порта (атака Каминского, 2008).
    # Настоящий резолвер такой ответ просто отбросит, но в перехваченном
    # трафике он виден и является самостоятельным индикатором атаки.
    for domain in args.domains:
        for _ in range(args.n_txid_fail_per_domain):
            txid = random.randint(0, 65535)
            wrong_txid = (txid + random.randint(1, 65000)) % 65536
            victim_port = random.randint(20000, 60000)
            ts += random.uniform(0.3, 1.5)
            add(ts, VICTIM_IP, TRUSTED_SERVER_IP, victim_port, LEGIT_PORT,
                build_dns_query(txid, domain))
            ts += 0.002
            add(ts, ATTACKER_SPOOFED_SRC_IP, VICTIM_IP, LEGIT_PORT, victim_port,
                build_dns_response(wrong_txid, domain, ATTACKER_REAL_DST_IP, ttl=86400))
            ts += 0.015
            add(ts, TRUSTED_SERVER_IP, VICTIM_IP, LEGIT_PORT, victim_port,
                build_dns_response(txid, domain, legit_ip[domain], ttl=300))

    with open(args.out_pcap, "wb") as f:
        f.write(global_header)
        for rec in records:
            f.write(rec)

    print(f"[make_synthetic_pcap] записано пакетов: {len(records)} -> {args.out_pcap}")
    print(f"[make_synthetic_pcap] легитимный сервер: {TRUSTED_SERVER_IP}, "
          f"жертва: {VICTIM_IP}, атакующий подделывает src={ATTACKER_SPOOFED_SRC_IP} "
          f"-> A-запись указывает на {ATTACKER_REAL_DST_IP}")


if __name__ == "__main__":
    main()
