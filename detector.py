# -*- coding: utf-8 -*-
"""
detector.py
Ядро анализа: сравнение фактически наблюдённых ответов DNS с эталоном
(baseline.json из parse_dig.py / доверенного сервера) и оценка вероятности
подмены.

Реализовано:
  1. Признаки подмены (эвристики из задания).
  2. Критерий Манна-Уитни (scipy.stats.mannwhitneyu) для сравнения
     распределений TTL "подозрительной" группы и эталонной группы.
  3. Контрольная карта Шухарта (p-карта) для доли неожиданных ответов
     по временным окнам.
  4. Байесовский вывод (наивный байесовский набор отношений правдоподобия)
     для апостериорной вероятности подмены на событие.
  5. Извлечение IOC, построение матрицы ошибок и PR-кривой (если есть
     размеченные данные), генерация читаемого отчёта и NL-правила
     обнаружения со ссылками на CWE-345 / OWASP / атаку Каминского.

Запуск:
    python3 detector.py --baseline logs/baseline.json --train logs/train.jsonl \\
        --events logs/test.jsonl --outdir reports
"""

import argparse
import json
import math
import os
from collections import defaultdict

import numpy as np
import pandas as pd
from scipy.stats import mannwhitneyu
from sklearn.metrics import confusion_matrix, precision_recall_curve, auc

from dns_common import read_jsonl

TTL_STD_FLOOR = 5.0            # не считать аномалией мелкий разброс TTL

# ----------------------------------------------------------------------
# 1. Конфигурация порогов (документируется в NL-правиле в самом конце)
# ----------------------------------------------------------------------
TTL_Z_THRESHOLD = 3.0          # порог "резкого отличия" TTL, в сигмах
TTL_HARD_RATIO = 10.0          # либо TTL в X раз больше эталонного максимума
RAPID_FLIP_WINDOW_SEC = 120.0  # окно "повторного разрешения в другой IP"
SHEWHART_WINDOW_SEC = 30.0     # ширина окна для p-карты Шухарта
PRIOR_SPOOF_RATE = 0.02        # априорная вероятность подмены "по умолчанию"
DEFAULT_LR = {                 # LR по умолчанию (если нет размеченных данных для обучения),
    "wrong_server": 25.0,      # основаны на CWE-345 / OWASP: эти признаки почти
    "ttl_anomaly": 6.0,        # никогда не встречаются у легитимного трафика
    "suspicious_ip": 8.0,
    "port_mismatch": 40.0,
    "rapid_flip": 10.0,
    "txid_mismatch": 60.0,     # несовпадение TXID — у легитимного DNS-обмена
                               # невозможно в принципе (это прямое нарушение
                               # протокола), поэтому самый сильный индикатор
}

# ----------------------------------------------------------------------
# 2. Загрузка эталона и событий
# ----------------------------------------------------------------------
def load_baseline(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_events(paths) -> list:
    events = []
    for p in paths:
        events.extend(list(read_jsonl(p)))
    events.sort(key=lambda e: e["ts"])
    return events


# ----------------------------------------------------------------------
# 3. Извлечение признаков подмены для каждого события
# ----------------------------------------------------------------------
def extract_features(events: list, baseline: dict) -> pd.DataFrame:
    rows = []
    last_ip_for_key = {}  # (query_src_ip, domain) -> (ip, ts)  для rapid_flip

    for ev in events:
        domain = ev["domain"]
        base = baseline.get(domain, {})
        expected_server_ip = base.get("expected_server_ip")
        ttl_mean = base.get("ttl_mean")
        ttl_values = base.get("ttl_values") or []
        ttl_std = max(float(np.std(ttl_values)), TTL_STD_FLOOR) if ttl_values else TTL_STD_FLOOR
        ttl_max_base = max(ttl_values) if ttl_values else 300

        answers = ev.get("answers") or [{"ip": None, "ttl": None}]
        expected_ip = base.get("expected_ip")
        expected_ips = set(base.get("expected_ips") or ([expected_ip] if expected_ip else []))
        # проверяем ВСЕ A-записи: подозрительная может быть не первой
        primary = next((a for a in answers if expected_ips and a.get("ip")
                        and a["ip"] not in expected_ips), answers[0])
        obs_ip = primary.get("ip")
        obs_ttl = primary.get("ttl")

        # --- признак 1: ответ пришёл не от ожидаемого сервера ---
        wrong_server = bool(
            expected_server_ip and ev.get("resp_src_ip") and
            ev["resp_src_ip"] != expected_server_ip
        )

        # --- признак 2: TTL резко отличается (z-оценка либо грубое соотношение) ---
        ttl_anomaly = False
        ttl_z = None
        if obs_ttl is not None and ttl_mean is not None:
            ttl_z = abs(obs_ttl - ttl_mean) / max(ttl_std, 1e-6)
            if ttl_z > TTL_Z_THRESHOLD or obs_ttl > TTL_HARD_RATIO * max(ttl_max_base, 1):
                ttl_anomaly = True

        # --- признак 3: подозрительный IP среди ответа ---
        # любой неожиданный адрес, включая частный: атакующий может быть в LAN
        suspicious_ip = bool(obs_ip and expected_ips and obs_ip not in expected_ips)

        # --- признак 4а: несоответствие порта назначения ответа ---
        port_mismatch = bool(
            ev.get("resp_dst_port") is not None and
            ev.get("query_src_port") is not None and
            ev["resp_dst_port"] != ev["query_src_port"]
        ) or bool(
            ev.get("resp_src_port") is not None and
            ev.get("query_dst_port") is not None and
            ev["resp_src_port"] != ev["query_dst_port"]
        )

        # --- признак 4б: несоответствие ID транзакции (отдельный признак) ---
        # query_txid — TXID, который ОТПРАВИЛА жертва; txid — TXID, который
        # РЕАЛЬНО пришёл в этом ответе. У легитимного DNS-обмена они обязаны
        # совпадать всегда; если нет — это стопроцентное нарушение протокола
        # (неудачная попытка атакующего подобрать/угадать идентификатор,
        # как в атаке Каминского). lab_victim.py и pcap_to_jsonl.py теперь
        # НЕ отбрасывают такие ответы заранее — они доходят досюда специально,
        # чтобы этот признак мог сработать.
        txid_mismatch = bool(
            ev.get("query_txid") is not None and
            ev.get("txid") is not None and
            ev["query_txid"] != ev["txid"]
        )

        # --- признак 5: повторное разрешение домена в другой IP за короткое время ---
        key = (ev.get("query_src_ip"), domain)
        rapid_flip = False
        prev = last_ip_for_key.get(key)
        if prev is not None and obs_ip is not None:
            prev_ip, prev_ts = prev
            # возврат к ожидаемому адресу после подмены флагом не считаем
            if prev_ip != obs_ip and obs_ip not in expected_ips and (ev["ts"] - prev_ts) <= RAPID_FLIP_WINDOW_SEC:
                rapid_flip = True
        if obs_ip is not None:
            last_ip_for_key[key] = (obs_ip, ev["ts"])

        unexpected = any([wrong_server, ttl_anomaly, suspicious_ip,
                          port_mismatch, txid_mismatch, rapid_flip])

        rows.append({
            "ts": ev["ts"],
            "domain": domain,
            "query_txid": ev.get("query_txid"),
            "txid": ev.get("txid"),
            "resp_src_ip": ev.get("resp_src_ip"),
            "obs_ip": obs_ip,
            "obs_ttl": obs_ttl,
            "ttl_z": ttl_z,
            "expected_ip": expected_ip,
            "expected_server_ip": expected_server_ip,
            "wrong_server": wrong_server,
            "ttl_anomaly": ttl_anomaly,
            "suspicious_ip": suspicious_ip,
            "port_mismatch": port_mismatch,
            "txid_mismatch": txid_mismatch,
            "rapid_flip": rapid_flip,
            "unexpected": unexpected,
            "label": ev.get("label"),
            "variant": ev.get("variant"),
        })
    return pd.DataFrame(rows)


# ----------------------------------------------------------------------
# 4. Критерий Манна-Уитни: сравнение распределений TTL
# ----------------------------------------------------------------------
def mann_whitney_ttl_test(df: pd.DataFrame, baseline: dict) -> dict:
    all_baseline_ttls = []
    for b in baseline.values():
        all_baseline_ttls.extend(b.get("ttl_values") or [])

    # группы формируются по признакам, не зависящим от TTL (иначе круг в доказательстве)
    flag = df[[c for c in INDICATOR_COLS if c != "ttl_anomaly"]].any(axis=1)
    suspicious_ttls = df.loc[flag, "obs_ttl"].dropna().tolist()
    normal_ttls = df.loc[~flag, "obs_ttl"].dropna().tolist()

    result = {"n_suspicious": len(suspicious_ttls), "n_baseline_or_normal": None,
              "statistic": None, "p_value": None, "conclusion": None}

    reference = all_baseline_ttls if len(all_baseline_ttls) >= 5 else normal_ttls
    result["n_baseline_or_normal"] = len(reference)

    if len(suspicious_ttls) >= 3 and len(reference) >= 3:
        stat, p = mannwhitneyu(suspicious_ttls, reference, alternative="two-sided")
        result["statistic"] = float(stat)
        result["p_value"] = float(p)
        result["conclusion"] = (
            "распределения TTL статистически значимо различаются (p < 0.05) — "
            "подтверждает гипотезу о подмене записей"
            if p < 0.05 else
            "статистически значимых различий TTL не обнаружено на заданном уровне"
        )
    else:
        result["conclusion"] = "недостаточно наблюдений для критерия Манна-Уитни"
    return result


# ----------------------------------------------------------------------
# 5. Контрольная карта Шухарта (p-карта) по доле неожиданных ответов
# ----------------------------------------------------------------------
def shewhart_p_chart(df: pd.DataFrame, clean: pd.DataFrame = None, window_sec: float = SHEWHART_WINDOW_SEC) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame()
    t0 = df["ts"].min()
    df = df.copy()
    df["window"] = ((df["ts"] - t0) // window_sec).astype(int)

    agg = df.groupby("window").agg(
        n=("unexpected", "size"),
        unexpected_count=("unexpected", "sum"),
        t_start=("ts", "min"),
    ).reset_index()
    agg["p"] = agg["unexpected_count"] / agg["n"]

    # фаза I: центральная линия только по заведомо чистым данным (сглаживание Лапласа)
    if clean is None or clean.empty:
        raise ValueError("для карты Шухарта нужен чистый калибровочный участок")
    p_bar = (clean["unexpected"].sum() + 1) / (len(clean) + 2)
    agg["center_line"] = p_bar
    # индивидуальные контрольные пределы (n варьируется по окнам)
    agg["sigma"] = np.sqrt(np.maximum(p_bar * (1 - p_bar) / agg["n"].replace(0, np.nan), 0))
    agg["ucl"] = np.minimum(1.0, p_bar + 3 * agg["sigma"])
    agg["lcl"] = np.maximum(0.0, p_bar - 3 * agg["sigma"])
    agg["out_of_control"] = agg["p"] > agg["ucl"]
    return agg


# ----------------------------------------------------------------------
# 6. Байесовский вывод (наивное комбинирование отношений правдоподобия)
# ----------------------------------------------------------------------
INDICATOR_COLS = ["wrong_server", "ttl_anomaly", "suspicious_ip",
                   "port_mismatch", "txid_mismatch", "rapid_flip"]


def learn_likelihood_ratios(train_df: pd.DataFrame) -> dict:
    """P(признак|подмена) и P(признак|норма) по обучающему набору (Лаплас).
    Без обучающего набора: экспертные LR, отсутствие признака не учитывается."""
    lr = {}
    pos = train_df[train_df["label"] == 1] if not train_df.empty else train_df
    neg = train_df[train_df["label"] == 0] if not train_df.empty else train_df
    for col in INDICATOR_COLS:
        if len(pos) >= 5 and len(neg) >= 5:
            p1 = (pos[col].sum() + 1) / (len(pos) + 2)
            p0 = (neg[col].sum() + 1) / (len(neg) + 2)
            absent = (1 - p1) / (1 - p0)
        else:
            p1, p0, absent = 0.6, 0.6 / DEFAULT_LR[col], 1.0
        lr[col] = {"p1": float(p1), "p0": float(p0), "absent": float(absent)}
    return lr


def weights(lr: dict, col: str):
    """Вклад признака в логарифм шансов: (если есть, если нет)."""
    return math.log(lr[col]["p1"] / lr[col]["p0"]), math.log(lr[col]["absent"])


def choose_threshold(train_df: pd.DataFrame) -> float:
    """Порог с максимальной F1 на ОБУЧАЮЩЕМ наборе (берём середину интервала)."""
    y = train_df["label"].astype(int).values
    scores = train_df["posterior"].values
    levels = np.unique(np.concatenate([[0.0], scores]))
    best, best_f1 = 0.5, -1.0
    for lo, hi in zip(levels[:-1], levels[1:]):
        t = (lo + hi) / 2
        pred = scores >= t
        f1 = 2 * (pred & (y == 1)).sum() / max(pred.sum() + (y == 1).sum(), 1)
        if f1 > best_f1:
            best, best_f1 = float(t), f1
    return best


def bayesian_posterior(df: pd.DataFrame, lr: dict, prior: float = PRIOR_SPOOF_RATE) -> pd.Series:
    prior_odds = prior / (1 - prior)
    log_odds = np.log(prior_odds) * np.ones(len(df))
    for col in INDICATOR_COLS:
        present, absent = weights(lr, col)
        contrib = np.where(df[col].values.astype(bool), present, absent)
        log_odds = log_odds + contrib
    odds = np.exp(log_odds)
    posterior = odds / (1 + odds)
    return pd.Series(posterior, index=df.index)


# ----------------------------------------------------------------------
# 7. Метрики качества (нужны размеченные данные — синтетика)
# ----------------------------------------------------------------------
def _pr(y, pred):
    tp = int((pred & (y == 1)).sum())
    return (tp / pred.sum() if pred.sum() else 0.0), tp / max((y == 1).sum(), 1)


def evaluate_metrics(test_df, lr, threshold, outdir) -> dict:
    y = test_df["label"].astype(int).values
    score = test_df["posterior"].values
    pred = score >= threshold
    tn, fp, fn, tp = confusion_matrix(y, pred.astype(int), labels=[0, 1]).ravel()
    prec, rec, _ = precision_recall_curve(y, score)
    precision, recall = _pr(y, pred)
    pd.DataFrame({"precision": prec, "recall": rec}).to_csv(
        os.path.join(outdir, "precision_recall_points.csv"), index=False)
    by_variant = {v: f"{int(g.sum())}/{len(g)}" for v, g in
                  pd.Series(pred).groupby(test_df["variant"].values)}

    # abl: те же порог и веса, но один признак отключён
    ablation = {}
    for col in INDICATOR_COLS:
        cut_lr = {**lr, col: {"p1": 0.5, "p0": 0.5, "absent": 1.0}}
        ablation[col] = _pr(y, bayesian_posterior(test_df, cut_lr).values >= threshold)

    lines = ["# Вклад признаков", "",
             "Вес = натуральный логарифм отношения правдоподобия. Положительный повышает "
             "вероятность подмены, отрицательный понижает.", "",
             "| Признак | P(x/подмена) | P(x/норма) | вес, если есть | вес, если нет | "
             "precision без него | recall без него |", "|---|---|---|---|---|---|---|"]
    for col in INDICATOR_COLS:
        a, b = weights(lr, col)
        lines.append(f"| {col} | {lr[col]['p1']:.3f} | {lr[col]['p0']:.3f} | {a:+.2f} | "
                     f"{b:+.2f} | {ablation[col][0]:.3f} | {ablation[col][1]:.3f} |")
    lines += ["", f"Со всеми признаками: precision {precision:.3f}, recall {recall:.3f}.",
              "", "Найдено по сценариям (для legit это ложные срабатывания):", ""]
    lines += [f"- {k}: {v}" for k, v in by_variant.items()]
    with open(os.path.join(outdir, "feature_explanation.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    return {"confusion_matrix": {"TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp)},
            "precision": float(precision), "recall": float(recall),
            "pr_auc": float(auc(rec, prec)), "threshold_used": threshold,
            "flagged_by_variant": by_variant}


# ----------------------------------------------------------------------
# 8. Извлечение IOC и формирование сводки по доменам
# ----------------------------------------------------------------------
def extract_iocs(df: pd.DataFrame, threshold: float) -> list:
    flagged = df[df["posterior"] >= threshold]
    iocs = []
    for domain, grp in flagged.groupby("domain"):
        expected_ip = grp["expected_ip"].iloc[0]
        observed_ips = sorted(set(grp.loc[grp["suspicious_ip"], "obs_ip"].dropna()))
        iocs.append({
            "domain": domain,
            "expected_ip": expected_ip,
            "observed_suspect_ips": observed_ips,
            "n_events": int(len(grp)),
            "max_posterior": float(grp["posterior"].max()),
            "first_seen": float(grp["ts"].min()),
            "last_seen": float(grp["ts"].max()),
            "indicators_triggered": sorted({
                col for col in INDICATOR_COLS if grp[col].any()
            }),
            "suspect_response_servers": sorted(set(grp.loc[grp["wrong_server"], "resp_src_ip"].dropna())),
        })
    return iocs


# ----------------------------------------------------------------------
# 9. Отчёт в стиле "вывод LLM-анализа" + NL-правило обнаружения
# ----------------------------------------------------------------------
def render_report(iocs: list, mw_result: dict, shewhart: pd.DataFrame) -> str:
    lines = ["# Отчёт по обнаружению подмены DNS-ответов", ""]
    lines.append(f"Всего доменов с индикаторами подмены: **{len(iocs)}**.")
    lines.append("")
    if not iocs:
        lines.append("Подозрительных случаев не обнаружено.")
    for i, ioc in enumerate(iocs, 1):
        lines.append(f"## Случай {i}: `{ioc['domain']}`")
        lines.append(f"- Ожидаемый (легитимный) IP-адрес: `{ioc['expected_ip']}`")
        lines.append(f"- Наблюдавшиеся подозрительные IP-адреса: "
                      f"{', '.join(ioc['observed_suspect_ips']) or '—'}")
        lines.append(f"- Число аномальных ответов: {ioc['n_events']}")
        lines.append(f"- Максимальная апостериорная вероятность подмены: "
                      f"{ioc['max_posterior']:.3f}")
        lines.append(f"- Сработавшие индикаторы: {', '.join(ioc['indicators_triggered'])}")
        if ioc["suspect_response_servers"]:
            lines.append(f"- Ответ пришёл от неожиданного сервера: "
                          f"{', '.join(ioc['suspect_response_servers'])}")
        lines.append(f"- Временной интервал: {ioc['first_seen']:.0f} — {ioc['last_seen']:.0f} (unix)")
        lines.append("- **Рекомендация:** считать разрешение имени скомпрометированным, "
                      "принудительно очистить DNS-кэш клиента/резолвера, заблокировать "
                      "перечисленные IP на периметре, перейти на DNSSEC/DoT/DoH для домена.")
        lines.append("")

    lines.append("## Статистическая проверка (критерий Манна-Уитни по TTL)")
    lines.append(f"- n(подозрительные)={mw_result['n_suspicious']}, "
                  f"n(эталон/норма)={mw_result['n_baseline_or_normal']}")
    if mw_result["p_value"] is not None:
        lines.append(f"- Статистика U={mw_result['statistic']:.2f}, p-value={mw_result['p_value']:.4g}")
    lines.append(f"- Вывод: {mw_result['conclusion']}")
    lines.append("")

    lines.append("## Контрольная карта Шухарта (доля неожиданных ответов по окнам)")
    if shewhart is not None and not shewhart.empty:
        n_out = int(shewhart["out_of_control"].sum())
        lines.append(f"- Окон вне контроля (p > UCL): {n_out} из {len(shewhart)}")
        lines.append(f"- Центральная линия p̄ = {shewhart['center_line'].iloc[0]:.4f}")
    else:
        lines.append("- недостаточно данных для построения карты")
    lines.append("")

    lines.append("## Правило обнаружения (естественный язык)")
    lines.append(render_nl_rule())
    return "\n".join(lines)


def render_nl_rule() -> str:
    return (
        "ПРАВИЛО: Ответ на DNS-запрос должен считаться результатом подмены "
        "(DNS response spoofing / cache poisoning, см. CWE-345 — "
        "«Insufficient Verification of Data Authenticity», и рекомендации OWASP "
        "по защите от DNS-спуфинга), если выполняется ХОТЯ БЫ ОДНО из условий:\n"
        "  1) IP-адрес источника ответа не совпадает с адресом ожидаемого "
        "(авторитетного/доверенного) DNS-сервера для данной зоны;\n"
        "  2) TTL записи отклоняется от исторического среднего более чем на "
        f"{TTL_Z_THRESHOLD} стандартных отклонения, либо более чем в "
        f"{TTL_HARD_RATIO:.0f} раз превышает типичный максимум (возможная "
        "попытка «закрепить» поддельную запись в кэше надолго);\n"
        "  3) Полученный IP-адрес не входит в эталонный набор адресов домена "
        "(частные адреса тоже проверяются);\n"
        "  4) Порт назначения ответа не совпадает с исходным портом запроса либо порт "
        "источника ответа не совпадает с портом, на который ушёл запрос — "
        "признак отсутствия эффективной рандомизации исходного порта на стороне "
        "клиента/резолвера, из-за чего атакующему проще попасть в нужный порт;\n"
        "  5) Идентификатор транзакции (Transaction ID) ответа не совпадает с "
        "TXID исходного запроса — это прямое и безусловное нарушение протокола "
        "DNS (легитимный ответ физически не может иметь другой TXID), типичный "
        "признак НЕУДАЧНОЙ попытки подбора 16-битного ID атакующим — ровно то, "
        "что атакующий вынужден делать вслепую в классической атаке "
        "Д. Каминского (2008), пока не рандомизирован исходный порт;\n"
        "  6) Один и тот же домен в течение короткого окна "
        f"({RAPID_FLIP_WINDOW_SEC:.0f} с) повторно разрешается в другой IP-адрес "
        "без видимой причины (смена баланса нагрузки, истечение TTL и т.п.).\n"
        "При срабатывании ОДНОГО индикатора событие помечается как подозрительное "
        "(для p-карты Шухарта); итоговая апостериорная вероятность подмены "
        "рассчитывается байесовским комбинированием отношений правдоподобия всех "
        "сработавших индикаторов и сравнивается с рабочим порогом принятия решения.\n\n"
        "Атака Каминского (2008): атакующий заставляет резолвер запрашивать случайные "
        "несуществующие поддомены, угадывает TXID, а в секциях authority/additional "
        "подставляет поддельное делегирование всей зоны. Неудачная попытка не мешает "
        "сразу повторить с новым именем. Признак: всплеск запросов случайных поддоменов "
        "и ответов с разными TXID. Ограничение: это средство анализирует только "
        "A-записи секции answer и такое делегирование не проверяет.\n\n"
        "Источники:\n"
        "- CWE-345: https://cwe.mitre.org/data/definitions/345.html\n"
        "- OWASP, DNS Cache Poisoning: "
        "https://wiki.owasp.org/images/b/b4/DNS_Cache_Poisoning%28OWASP_GHANA%29.pdf\n"
        "- CERT VU#800113 (уязвимость, описанная Каминским): "
        "https://www.kb.cert.org/vuls/id/800113"
    )


# ----------------------------------------------------------------------
# main
# ----------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--events", nargs="+", required=True, help="анализируемый трафик")
    ap.add_argument("--train", required=True,
                    help="размеченный обучающий JSONL (веса, порог, калибровка Шухарта)")
    ap.add_argument("--train-baseline", help="эталон обучающего стенда, если отличается")
    ap.add_argument("--threshold", type=float, help="по умолчанию подбирается на train")
    ap.add_argument("--outdir", default="reports")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    baseline = load_baseline(args.baseline)
    df = extract_features(load_events(args.events), baseline)
    train = extract_features(load_events([args.train]),
                             load_baseline(args.train_baseline or args.baseline))
    if df.empty:
        raise SystemExit("нет событий для анализа")
    if len(df) >= 5 and df["wrong_server"].mean() > 0.8:
        print("ВНИМАНИЕ: почти все ответы от 'чужого' сервера - проверьте, "
              "что эталон снят в той же сети")

    lr = learn_likelihood_ratios(train)
    df["posterior"] = bayesian_posterior(df, lr)
    train["posterior"] = bayesian_posterior(train, lr)
    threshold = args.threshold if args.threshold is not None else choose_threshold(train)

    mw = mann_whitney_ttl_test(df, baseline)
    shewhart = shewhart_p_chart(df, clean=train[train["label"] == 0])
    iocs = extract_iocs(df, threshold)
    metrics = (evaluate_metrics(df, lr, threshold, args.outdir)
               if df["label"].notna().all() else
               {"note": "трафик не размечен - метрики не строятся",
                "threshold_used": threshold})

    df.to_csv(os.path.join(args.outdir, "events_scored.csv"), index=False)
    shewhart.to_csv(os.path.join(args.outdir, "shewhart_chart.csv"), index=False)
    for name, obj in (("iocs.json", iocs), ("metrics.json", metrics),
                      ("likelihood_ratios.json", lr)):
        with open(os.path.join(args.outdir, name), "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
    with open(os.path.join(args.outdir, "report.md"), "w", encoding="utf-8") as f:
        f.write(render_report(iocs, mw, shewhart))
    print(f"[detector] событий {len(df)}, доменов с IOC {len(iocs)}, порог {threshold:.3f}")
    print(f"[detector] метрики: {metrics}")


if __name__ == "__main__":
    main()
