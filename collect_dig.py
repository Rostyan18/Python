# -*- coding: utf-8 -*-
"""Снимает настоящий вывод dig у жертвы по всем доменам стенда в один файл.
Запускать при работающем lab_trusted_server.py и ОСТАНОВЛЕННОМ lab_spoofer.py."""
import os
import subprocess

from dns_common import LAB_DOMAIN_ZONE, TRUSTED_SERVER_IP, TRUSTED_SERVER_PORT

OUT = "capture/victim_dig_output.txt"

os.makedirs("capture", exist_ok=True)
with open(OUT, "w", encoding="utf-8") as f:
    for domain in LAB_DOMAIN_ZONE:
        for _ in range(5):
            r = subprocess.run(
                ["dig", domain, "A", f"@{TRUSTED_SERVER_IP}", "-p", str(TRUSTED_SERVER_PORT)],
                capture_output=True, text=True, check=True)
            f.write(r.stdout)
print("сохранено:", OUT)
