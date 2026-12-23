# -*- coding: utf-8 -*-
"""
lab_trusted_server.py
Доверенный (легитимный) DNS-сервер учебного стенда на библиотеке dnslib.

Запуск (нужен пакет dnslib: pip install dnslib):
    python3 lab_trusted_server.py

Сервер слушает 127.0.0.1:5353 (UDP) и отвечает из статической зоны
LAB_DOMAIN_ZONE (dns_common.py) с TTL=300. Это "эталон", с которым детектор
будет сверять фактические ответы, увиденные жертвой.
"""

from dnslib import RR, QTYPE, A, DNSRecord
from dnslib.server import DNSServer, BaseResolver

from dns_common import LAB_DOMAIN_ZONE, TRUSTED_SERVER_IP, TRUSTED_SERVER_PORT


class LabResolver(BaseResolver):
    """Простой авторитативный резолвер: отвечает только по статической зоне."""

    def resolve(self, request: DNSRecord, handler) -> DNSRecord:
        reply = request.reply()
        qname = str(request.q.qname)
        qtype = QTYPE[request.q.qtype]

        if qtype == "A" and qname in LAB_DOMAIN_ZONE:
            ip = LAB_DOMAIN_ZONE[qname]
            reply.add_answer(
                RR(qname, QTYPE.A, rdata=A(ip), ttl=300)
            )
        else:
            reply.header.rcode = 3  # NXDOMAIN
        return reply


def main():
    resolver = LabResolver()
    server = DNSServer(resolver, address=TRUSTED_SERVER_IP, port=TRUSTED_SERVER_PORT)
    print(f"[trusted-server] слушаю udp://{TRUSTED_SERVER_IP}:{TRUSTED_SERVER_PORT}")
    print("[trusted-server] зона:", LAB_DOMAIN_ZONE)
    server.start_thread()
    try:
        while server.isAlive():
            server.thread.join(1)
    except KeyboardInterrupt:
        print("\n[trusted-server] остановка")
        server.stop()


if __name__ == "__main__":
    main()
