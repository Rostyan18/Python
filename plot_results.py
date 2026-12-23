# -*- coding: utf-8 -*-
"""
plot_results.py
Строит иллюстративные материалы по результатам detector.py:
  - матрицу ошибок (confusion matrix),
  - кривую точность-полнота (PR-curve),
  - контрольную карту Шухарта (доля неожиданных ответов по времени).

Запуск (после detector.py на размеченном наборе):
    python3 plot_results.py --reports reports
"""

import argparse
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import precision_recall_curve, ConfusionMatrixDisplay

from detector import INDICATOR_COLS, weights


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", default="reports")
    args = ap.parse_args()

    df = pd.read_csv(os.path.join(args.reports, "events_scored.csv"))
    with open(os.path.join(args.reports, "metrics.json"), encoding="utf-8") as f:
        threshold = json.load(f)["threshold_used"]
    with open(os.path.join(args.reports, "likelihood_ratios.json"), encoding="utf-8") as f:
        lr = json.load(f)
    y_true = df["label"].astype(int).values
    y_score = df["posterior"].values
    y_pred = (y_score >= threshold).astype(int)

    # --- вклад признаков ---
    fig, ax = plt.subplots(figsize=(6, 3.5))
    ax.barh(INDICATOR_COLS, [weights(lr, c)[0] for c in INDICATOR_COLS])
    ax.set_title("Вес признака при срабатывании, ln(LR)")
    fig.tight_layout()
    fig.savefig(os.path.join(args.reports, "feature_contribution.png"), dpi=150)
    plt.close(fig)

    # --- матрица ошибок ---
    fig, ax = plt.subplots(figsize=(4, 4))
    ConfusionMatrixDisplay.from_predictions(
        y_true, y_pred, display_labels=["легитимно", "подмена"], ax=ax, colorbar=False
    )
    ax.set_title("Матрица ошибок")
    fig.tight_layout()
    fig.savefig(os.path.join(args.reports, "confusion_matrix.png"), dpi=150)
    plt.close(fig)

    # --- PR-кривая ---
    precision, recall, _ = precision_recall_curve(y_true, y_score)
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.plot(recall, precision, marker=".")
    ax.set_xlabel("Полнота (recall)")
    ax.set_ylabel("Точность (precision)")
    ax.set_title("Кривая точность-полнота")
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(args.reports, "precision_recall_curve.png"), dpi=150)
    plt.close(fig)

    # --- карта Шухарта ---
    shewhart_path = os.path.join(args.reports, "shewhart_chart.csv")
    if os.path.exists(shewhart_path):
        sh = pd.read_csv(shewhart_path)
        fig, ax = plt.subplots(figsize=(7, 4))
        ax.plot(sh["window"], sh["p"], marker="o", label="доля неожиданных ответов")
        ax.plot(sh["window"], sh["center_line"], linestyle="--", label="центральная линия p̄")
        ax.plot(sh["window"], sh["ucl"], linestyle=":", color="red", label="UCL (p̄+3σ)")
        ax.fill_between(sh["window"], sh["lcl"], sh["ucl"], alpha=0.1, color="red")
        out = sh[sh["out_of_control"]]
        ax.scatter(out["window"], out["p"], color="red", zorder=5, label="вне контроля")
        ax.set_xlabel("Временное окно")
        ax.set_ylabel("Доля неожиданных ответов")
        ax.set_title("Контрольная карта Шухарта (p-карта)")
        ax.legend(fontsize=8)
        fig.tight_layout()
        fig.savefig(os.path.join(args.reports, "shewhart_chart.png"), dpi=150)
        plt.close(fig)

    print(f"[plot_results] графики сохранены в {args.reports}/")


if __name__ == "__main__":
    main()
