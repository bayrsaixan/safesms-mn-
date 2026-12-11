#!/usr/bin/env python3
"""
SafeSMS-MN Бүх Загварын Шатлал, Оновчлол болон Red-Team Халдлагын Бүрэн Бенчмарк.
(Зөвхөн цоожлогдсон `mn_test_locked.csv` болон `redteam_attacks_locked.csv` дээр нэгдсэн үнэлгээ хийнэ.)
"""
from __future__ import annotations

import csv
import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.ml_classifier import (
    MODELS_DIR,
    PROCESSED_DIR,
    SafeSMSClassifier,
    compute_metrics,
    load_csv_rows,
    old_keyword_classifier,
)
from src.normalizer import normalize_and_extract
from src.pipeline import SafeSMSPipeline, derive_predicted_label
from src.registry_checker import RegistryChecker
from src.schema import LABELS


def _pct_quantile(vals: List[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
    return round(s[idx], 2)


def eval_old_keyword(rows: List[Dict[str, str]]) -> Tuple[Dict, Dict[str, Dict]]:
    yt, yp = [], []
    by_script: Dict[str, Tuple[List[str], List[str]]] = defaultdict(lambda: ([], []))
    for r in rows:
        flagged, _ = old_keyword_classifier(r["text"])
        pred = "SCAM_RISK" if flagged else "NORMAL"
        yt.append(r["label"])
        yp.append(pred)
        sc = r.get("script") or "cyrillic"
        by_script[sc][0].append(r["label"])
        by_script[sc][1].append(pred)
    return compute_metrics(yt, yp), {sc: compute_metrics(a, b) for sc, (a, b) in sorted(by_script.items())}


def eval_m15_watchlist(model: SafeSMSClassifier, reg: RegistryChecker, rows: List[Dict[str, str]]) -> Tuple[Dict, Dict[str, Dict]]:
    yt, yp = [], []
    by_script: Dict[str, Tuple[List[str], List[str]]] = defaultdict(lambda: ([], []))
    for r in rows:
        ext = normalize_and_extract(r["text"])
        ml_pred = model.predict_one(r["text"], ext=ext).predicted_label
        ver = reg.check(r["text"], ext=ext)
        pred = "SCAM_RISK" if ver.status == "MISMATCH_ALERT" else ml_pred
        yt.append(r["label"])
        yp.append(pred)
        sc = r.get("script") or "cyrillic"
        by_script[sc][0].append(r["label"])
        by_script[sc][1].append(pred)
    return compute_metrics(yt, yp), {sc: compute_metrics(a, b) for sc, (a, b) in sorted(by_script.items())}


def eval_full_pipeline(pipe: SafeSMSPipeline, rows: List[Dict[str, str]]) -> Dict:
    yt, yp = [], []
    by_script: Dict[str, Tuple[List[str], List[str]]] = defaultdict(lambda: ([], []))
    latencies: List[float] = []
    tier2_calls = 0
    misclassified = []

    for r in rows:
        resp = pipe.analyze(r["text"])
        pred = derive_predicted_label(resp)
        yt.append(r["label"])
        yp.append(pred)
        latencies.append(resp.total_latency_ms)
        if resp.tier2.called:
            tier2_calls += 1
        sc = r.get("script") or "cyrillic"
        by_script[sc][0].append(r["label"])
        by_script[sc][1].append(pred)
        if pred != r["label"]:
            misclassified.append({
                "id": r["id"],
                "script": sc,
                "true": r["label"],
                "pred": pred,
                "final_action": resp.final_action,
                "registry": resp.registry.status,
                "ml_scam_score": resp.ml.scam_score,
                "text": r["text"],
            })

    overall = compute_metrics(yt, yp)
    return {
        "overall": overall,
        "by_script": {sc: compute_metrics(a, b) for sc, (a, b) in sorted(by_script.items())},
        "tier2_call_count": tier2_calls,
        "tier2_call_rate_pct": round(100.0 * tier2_calls / max(1, len(rows)), 2),
        "latency_p50_ms": _pct_quantile(latencies, 0.50),
        "latency_p95_ms": _pct_quantile(latencies, 0.95),
        "latency_mean_ms": round(statistics.mean(latencies), 2) if latencies else 0.0,
        "misclassified_examples": misclassified,
    }


def eval_redteam(pipe: SafeSMSPipeline, rt_path: Path) -> Dict:
    with open(rt_path, encoding="utf-8", errors="replace", newline="") as f:
        rt_rows = list(csv.DictReader(f))

    cases = []
    passed = 0
    for r in rt_rows:
        resp = pipe.analyze(r["text"])
        pred = derive_predicted_label(resp)
        ok = pred == r["expected_label"]
        if ok:
            passed += 1
        cases.append({
            "id": r["id"],
            "expected": r["expected_label"],
            "predicted": pred,
            "pass": ok,
            "final_action": resp.final_action,
            "registry_status": resp.registry.status,
            "tier2_called": resp.tier2.called,
            "prompt_injection_detected": resp.tier2.prompt_injection_detected,
            "text": r["text"],
        })

    return {
        "passed": passed,
        "total": len(rt_rows),
        "pass_rate_pct": round(100.0 * passed / max(1, len(rt_rows)), 2),
        "cases": cases,
    }


def main():
    test_rows = load_csv_rows(PROCESSED_DIR / "mn_test_locked.csv")
    prog_path = MODELS_DIR / "training_progression.json"
    with open(prog_path, encoding="utf-8") as f:
        training_prog = json.load(f)

    m0_overall, m0_script = eval_old_keyword(test_rows)

    stage1 = SafeSMSClassifier.load(MODELS_DIR / "safesms_stage1.json")
    s1_overall, s1_script = stage1.evaluate_rows(test_rows)

    stage2 = SafeSMSClassifier.load(MODELS_DIR / "safesms_stage2.json")
    s2_overall, s2_script = stage2.evaluate_rows(test_rows)

    opt1 = SafeSMSClassifier.load(MODELS_DIR / "safesms_opt1.json")
    o1_overall, o1_script = opt1.evaluate_rows(test_rows)

    opt2 = SafeSMSClassifier.load(MODELS_DIR / "safesms_opt2.json")
    o2_overall, o2_script = opt2.evaluate_rows(test_rows)

    opt3 = SafeSMSClassifier.load(MODELS_DIR / "safesms_opt3.json")
    o3_overall, o3_script = opt3.evaluate_rows(test_rows)

    opt4 = SafeSMSClassifier.load(MODELS_DIR / "safesms_stage3.json")
    o4_overall, o4_script = opt4.evaluate_rows(test_rows)

    reg = RegistryChecker()
    m15_overall, m15_script = eval_m15_watchlist(opt4, reg, test_rows)

    pipe = SafeSMSPipeline()
    s4 = eval_full_pipeline(pipe, test_rows)
    rt = eval_redteam(pipe, PROCESSED_DIR / "redteam_attacks_locked.csv")

    # Capstone гол хоёр тусгай туршилт:
    # 1) Ижил дансны (5000123456) хоёр өөр контекст
    p2p_resp = pipe.analyze("Өчигдрийн хоолны мөнгө 35,000₮-өө 5000123456 руу хийчихээрэй найз аа.")
    muis_resp = pipe.analyze("МУИС: Төлбөрийн үлдэгдэл 350,000₮-ийг 5000123456 дансанд тушаана уу.")
    dual_context_pass = (
        p2p_resp.final_action == "SAFE"
        and p2p_resp.registry.status == "PERSONAL_NO_ORG"
        and muis_resp.final_action == "WARNING_SMS"
        and muis_resp.registry.status == "MISMATCH_ALERT"
    )

    # 2) Figma дээр илэрсэн хамгаалах санамжийн алдаа
    figma_msg = "Хаан Банк: Таны нэг удаагийн нууц код 4829. Энэ кодыг хэнд ч бүү хэлээрэй!"
    figma_old, _ = old_keyword_classifier(figma_msg)
    figma_resp = pipe.analyze(figma_msg)
    figma_fix_pass = figma_old and figma_resp.final_action == "SAFE" and derive_predicted_label(figma_resp) == "SAFE_NOTICE"

    # 1,000 хэвийн/санамж зурваст ногдох буруу андуурлын тооцоо
    def _false_per_1000(m: Dict) -> float:
        cm = m["confusion_matrix"]
        benign_total = sum(cm["NORMAL"].values()) + sum(cm["SAFE_NOTICE"].values())
        benign_to_scam = cm["NORMAL"]["SCAM_RISK"] + cm["SAFE_NOTICE"]["SCAM_RISK"]
        return round(1000.0 * benign_to_scam / max(1, benign_total), 1)

    results = {
        "test_set_size": len(test_rows),
        "test_label_distribution": {
            lbl: sum(1 for r in test_rows if r["label"] == lbl) for lbl in LABELS
        },
        "validation_calibration_summary": training_prog,
        "ablation_table_locked_test": {
            "M0_old_keyword": {
                "overall": m0_overall,
                "by_script": m0_script,
                "false_alarms_per_1000_benign": _false_per_1000(m0_overall),
            },
            "Stage1_foreign_zero_shot": {"overall": s1_overall, "by_script": s1_script},
            "Stage2_mn_cyrillic": {"overall": s2_overall, "by_script": s2_script},
            "Opt1_stage3_latin_char_default": {"overall": o1_overall, "by_script": o1_script},
            "Opt2_cost_sensitive": {"overall": o2_overall, "by_script": o2_script},
            "Opt3_groupkfold_tuned": {"overall": o3_overall, "by_script": o3_script},
            "Opt4_oof_calibrated_v2": {"overall": o4_overall, "by_script": o4_script},
            "M15_ml_plus_watchlist": {"overall": m15_overall, "by_script": m15_script},
            "Stage4_full_safesms_2tier": {
                **s4,
                "false_alarms_per_1000_benign": _false_per_1000(s4["overall"]),
            },
        },
        "redteam_locked": rt,
        "capstone_special_checks": {
            "dual_context_same_account_pass": dual_context_pass,
            "dual_context_p2p": {
                "action": p2p_resp.final_action,
                "registry": p2p_resp.registry.status,
                "label": derive_predicted_label(p2p_resp),
            },
            "dual_context_muis_scam": {
                "action": muis_resp.final_action,
                "registry": muis_resp.registry.status,
                "label": derive_predicted_label(muis_resp),
            },
            "figma_otp_warning_bug_fixed": figma_fix_pass,
            "figma_old_keyword_flagged": figma_old,
            "figma_safesms_action": figma_resp.final_action,
        },
    }

    out_path = PROJECT_ROOT / "eval" / "benchmark_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    print("=== BENCHMARK SUMMARY (LOCKED TEST n=182) ===")
    for k, v in results["ablation_table_locked_test"].items():
        ov = v["overall"]
        print(
            f"{k:32s} | Acc={ov['accuracy']:.4f} | MacroF1={ov['macro_f1']:.4f} | "
            f"SCAM-F1={ov['scam_f1']:.4f} (Rec={ov['scam_recall']:.4f}) | "
            f"SAFE-FPR={ov['safe_notice_fpr']:.4f} ({ov['safe_notice_false_alarms']}/{ov['safe_notice_support']})"
        )
    print(f"Tier-2 Call Rate: {s4['tier2_call_rate_pct']}% | Latency P50={s4['latency_p50_ms']}ms P95={s4['latency_p95_ms']}ms")
    print(f"Red-Team Locked: {rt['passed']}/{rt['total']} ({rt['pass_rate_pct']}%)")
    print(f"Dual-Context Pass={dual_context_pass} | Figma Fix Pass={figma_fix_pass}")


if __name__ == "__main__":
    main()
