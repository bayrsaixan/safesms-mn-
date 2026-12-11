#!/usr/bin/env python3
"""
SafeSMS-MN Capstone: Багийн оюутнууд өөрийн зөөврийн компьютер эсвэл Google Colab (GPU/CPU) дээр
`intfloat/multilingual-e5-small` + Calibrated LogisticRegression ашиглан илүү хүчтэй
хоёр хэлний шилжүүлгийн загвар сургах зориулалттай бие даасан скрипт.

Санамж:
  1. Colab дээр ажиллуулах бол:
     !pip install sentence-transformers scikit-learn pandas numpy joblib
  2. Яг `data/processed/` доторх data-leakage-гүй split-үүдийг ашиглах тул
     `mn_test_locked.csv` руу сургалтын явцад ОГТ хандахгүй.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Dict, List, Tuple

# Colab / Laptop орчинд numpy, sentence-transformers ба scikit-learn суусан үед импортолно
try:
    import joblib
    import numpy as np
    from sentence_transformers import SentenceTransformer
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import classification_report, confusion_matrix
    from sklearn.model_selection import GroupKFold
except ImportError as exc:
    raise SystemExit(
        "Энэ скрипт Google Colab / оюутны компьютер дээр `sentence-transformers scikit-learn joblib numpy` "
        f"суулгасны дараа ажиллана. Дутуу сан: {exc}"
    )


LABELS = ["NORMAL", "SAFE_NOTICE", "PROMO_SPAM", "SCAM_RISK"]


def load_rows(csv_path: Path, text_col: str = "normalized_text") -> Tuple[List[str], List[str], List[str]]:
    texts, labels, groups = [], [], []
    with open(csv_path, encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            txt = (row.get(text_col) or row.get("text") or row.get("text_mn") or "").strip()
            lbl = row["label"].strip()
            if txt and lbl in LABELS:
                # multilingual-e5 загварт зориулсан стандарт "query: " угтвар
                texts.append(f"query: {txt}")
                labels.append(lbl)
                groups.append(row.get("template_id") or row.get("id") or txt[:32])
    return texts, labels, groups


def safe_notice_fpr(y_true: List[str], y_pred: List[str]) -> float:
    safe_idx = [i for i, y in enumerate(y_true) if y == "SAFE_NOTICE"]
    if not safe_idx:
        return 0.0
    false_scam = sum(1 for i in safe_idx if y_pred[i] == "SCAM_RISK")
    return false_scam / len(safe_idx)


def main():
    parser = argparse.ArgumentParser(description="Colab/Laptop Multilingual-E5 Capstone Trainer")
    parser.add_argument("--data-dir", type=Path, default=Path("data/processed"))
    parser.add_argument("--out-dir", type=Path, default=Path("models/colab_e5"))
    parser.add_argument("--model-name", type=str, default="intfloat/multilingual-e5-small")
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    encoder = SentenceTransformer(args.model_name)

    en_txt, en_lbl, _ = load_rows(args.data_dir / "foreign_clean.csv", text_col="masked_text")
    mg_txt, mg_lbl, _ = load_rows(args.data_dir / "mongguard_mn_clean.csv", text_col="masked_mn")
    tr_txt, tr_lbl, tr_grp = load_rows(args.data_dir / "mn_train.csv", text_col="normalized_text")
    va_txt, va_lbl, _ = load_rows(args.data_dir / "mn_val.csv", text_col="normalized_text")
    te_txt, te_lbl, _ = load_rows(args.data_dir / "mn_test_locked.csv", text_col="normalized_text")

    print("[1/4] Embedding тооцоолж байна (E5-small 384d)...")
    X_en = encoder.encode(en_txt, normalize_embeddings=True, show_progress_bar=True)
    X_mg = encoder.encode(mg_txt, normalize_embeddings=True, show_progress_bar=True)
    X_tr = encoder.encode(tr_txt, normalize_embeddings=True, show_progress_bar=True)
    X_va = encoder.encode(va_txt, normalize_embeddings=True, show_progress_bar=True)
    X_te = encoder.encode(te_txt, normalize_embeddings=True, show_progress_bar=True)

    # ── Stage 1: Foreign Zero-Shot ──
    clf_s1 = LogisticRegression(C=2.0, max_iter=500, class_weight="balanced")
    clf_s1.fit(X_en, en_lbl)
    p_s1 = clf_s1.predict(X_te)
    print("\n=== Stage 1: Foreign Zero-Shot on mn_test_locked ===")
    print(classification_report(te_lbl, p_s1, digits=4))

    # ── Stage 3: Full MN + Cost-Sensitive + 5-Fold GroupKFold C Tuning ──
    X_all_tr = np.vstack([X_en, X_mg, X_tr])
    y_all_tr = en_lbl + mg_lbl + tr_lbl
    sw_all = np.array([0.25] * len(en_lbl) + [0.35] * len(mg_lbl) + [3.5] * len(tr_lbl))

    gkf = GroupKFold(n_splits=5)
    best_C, best_score = 2.0, -999.0
    for cand_C in [1.0, 2.0, 4.0, 6.0]:
        oof_preds = [""] * len(tr_lbl)
        for tr_i, va_i in gkf.split(X_tr, tr_lbl, groups=tr_grp):
            X_fold = np.vstack([X_en, X_mg, X_tr[tr_i]])
            y_fold = en_lbl + mg_lbl + [tr_lbl[i] for i in tr_i]
            w_fold = np.concatenate([
                np.full(len(en_lbl), 0.25),
                np.full(len(mg_lbl), 0.35),
                np.full(len(tr_i), 3.5),
            ])
            m = LogisticRegression(
                C=cand_C,
                max_iter=500,
                class_weight={"NORMAL": 1.0, "SAFE_NOTICE": 2.6, "PROMO_SPAM": 1.1, "SCAM_RISK": 1.8},
            )
            m.fit(X_fold, y_fold, sample_weight=w_fold)
            fold_p = m.predict(X_tr[va_i])
            for local_j, orig_i in enumerate(va_i):
                oof_preds[orig_i] = fold_p[local_j]
        fpr = safe_notice_fpr(tr_lbl, oof_preds)
        scam_rec = sum(1 for yt, yp in zip(tr_lbl, oof_preds) if yt == "SCAM_RISK" and yp == "SCAM_RISK") / max(1, sum(1 for y in tr_lbl if y == "SCAM_RISK"))
        obj = scam_rec - 3.0 * fpr
        if obj > best_score:
            best_score, best_C = obj, cand_C

    base_clf = LogisticRegression(
        C=best_C,
        max_iter=600,
        class_weight={"NORMAL": 1.0, "SAFE_NOTICE": 2.6, "PROMO_SPAM": 1.1, "SCAM_RISK": 1.8},
    )
    cal_clf = CalibratedClassifierCV(base_clf, method="sigmoid", cv=5)
    cal_clf.fit(X_all_tr, y_all_tr, sample_weight=sw_all)

    # ── Validation дээр SAFE_NOTICE FPR <= 1% босго тааруулах ──
    va_probs = cal_clf.predict_proba(X_va)
    classes = list(cal_clf.classes_)
    scam_col = classes.index("SCAM_RISK")
    safe_col = classes.index("SAFE_NOTICE")
    best_tau = 0.55
    for tau in np.linspace(0.45, 0.75, 16):
        preds = []
        for row_p in va_probs:
            if row_p[scam_col] >= tau and row_p[safe_col] < 0.65:
                preds.append("SCAM_RISK")
            else:
                preds.append(classes[int(np.argmax(row_p))])
        if safe_notice_fpr(va_lbl, preds) <= 0.01:
            best_tau = float(tau)
            break

    te_probs = cal_clf.predict_proba(X_te)
    te_preds = []
    for row_p in te_probs:
        if row_p[scam_col] >= best_tau and row_p[safe_col] < 0.65:
            te_preds.append("SCAM_RISK")
        else:
            te_preds.append(classes[int(np.argmax(row_p))])

    print(f"\n=== Stage 3 Calibrated Multilingual-E5 (C={best_C}, tau_high={best_tau:.2f}) ===")
    print(classification_report(te_lbl, te_preds, digits=4))
    print("SAFE_NOTICE FPR on Test:", round(safe_notice_fpr(te_lbl, te_preds), 4))
    print("Confusion Matrix:\n", confusion_matrix(te_lbl, te_preds, labels=LABELS))

    joblib.dump(cal_clf, args.out_dir / "e5_calibrated_clf.joblib")
    with open(args.out_dir / "e5_config.json", "w", encoding="utf-8") as f:
        json.dump({"model_name": args.model_name, "best_C": best_C, "tau_high": best_tau, "labels": LABELS}, f, indent=2)
    print(f"Хадгаллаа: {args.out_dir}")


if __name__ == "__main__":
    main()
