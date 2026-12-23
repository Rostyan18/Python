# -*- coding: utf-8 -*-
"""Отчёт большой языковой модели по найденным IOC (Anthropic API).

    export ANTHROPIC_API_KEY=...
    python3 llm_report.py reports
"""
import json
import os
import sys
import urllib.request

MODEL = os.environ.get("LLM_MODEL", "claude-sonnet-5-6")


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "reports"
    with open(os.path.join(outdir, "iocs.json"), encoding="utf-8") as f:
        iocs = json.load(f)
    if not iocs:
        raise SystemExit("IOC нет - отчёт не нужен")
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise SystemExit("задайте переменную окружения ANTHROPIC_API_KEY")
    prompt = ("Ты аналитик ИБ. По данным ниже напиши отчёт на русском. Для каждого домена "
              "укажи домен, ожидаемый IP, фактические IP, признаки, рекомендации. "
              "Ничего не придумывай сверх данных.\n" + json.dumps(iocs, ensure_ascii=False))
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=json.dumps({"model": MODEL, "max_tokens": 4000,
                         "messages": [{"role": "user", "content": prompt}]}).encode(),
        headers={"x-api-key": key, "anthropic-version": "2023-06-01",
                 "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        reply = json.load(r)
    text = "".join(b.get("text", "") for b in reply["content"])
    # проверка, что модель не потеряла и не исказила факты
    missing = [v for i in iocs for v in
               [i["domain"].rstrip("."), i["expected_ip"], *i["observed_suspect_ips"]]
               if v not in text]
    note = f"\n\n> Проверка: в тексте отсутствуют {missing}" if missing else ""
    with open(os.path.join(outdir, "llm_report.md"), "w", encoding="utf-8") as f:
        f.write(f"<!-- модель: {reply.get('model', MODEL)} -->\n{text}{note}\n")
    print("сохранено:", os.path.join(outdir, "llm_report.md"))


if __name__ == "__main__":
    main()
