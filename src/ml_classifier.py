from __future__ import annotations

import csv
import json
import math
import random
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.cross_lingual_bridge import CrossLingualBridge
from src.normalizer import normalize_and_extract
from src.schema import EntityExtraction, LABELS, MLPrediction
from src.sparse_ml import SparseMultinomialLogReg, SparseTfidfVectorizer

PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"
MODELS_DIR = PROJECT_ROOT / "models"

OLD_KEYWORD_RE = re.compile(
    r"(?i)(?:код|нууц|данс|шилжүүл|хожлоо|тушаа|баталгаажуул|түгжигд|хямдар|"
    r"http|www\.|otp|pin|cvv|kod|nuuts|dans|shiljuul|hojloo|tulbur)"
)


def old_keyword_classifier(raw_text: str) -> Tuple[bool, str]:
    """
    Хуучин энгийн түлхүүр үгийн шүүлтүүр (M0 Baseline).
    Өгүүлбэрийн утга ба сөрөг анхааруулга ('хэнд ч бүү хэлээрэй')-ийг ялгалгүй сэжигтэй гэж андуурдаг.
    """
    hits = sorted(set(m.group(0).lower() for m in OLD_KEYWORD_RE.finditer(raw_text or "")))
    if not hits:
        return False, "Сэжигтэй түлхүүр үг олдсонгүй."
    joined = ", ".join(hits[:4])
    if any(k in hits for k in ("нууц", "код", "otp", "pin", "nuuts", "kod", "cvv")):
        return True, f"Хувийн нууц код/мэдээлэл ('{joined}') дурдсан тул шууд сэжигтэй гэж тэмдэглэв."
    return True, f"Түлхүүр үг ('{joined}') давхцсан тул сэжигтэй гэж тэмдэглэв."


def load_csv_rows(path: Path) -> List[Dict[str, str]]:
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        return list(csv.DictReader(f))


def compute_metrics(
    y_true: Sequence[str],
    y_pred: Sequence[str],
    scam_probs: Optional[Sequence[float]] = None,
) -> Dict:
    n = len(y_true)
    cm: Dict[str, Dict[str, int]] = {t: {p: 0 for p in LABELS} for t in LABELS}
    correct = 0
    for yt, yp in zip(y_true, y_pred):
        cm[yt][yp] += 1
        if yt == yp:
            correct += 1

    per_class: Dict[str, Dict[str, float]] = {}
    f1s: List[float] = []
    for cls in LABELS:
        tp = cm[cls][cls]
        fp = sum(cm[other][cls] for other in LABELS if other != cls)
        fn = sum(cm[cls][other] for other in LABELS if other != cls)
        supp = sum(cm[cls].values())
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        per_class[cls] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": supp,
        }
        if supp > 0:
            f1s.append(f1)

    safe_total = sum(cm["SAFE_NOTICE"].values())
    safe_as_scam = cm["SAFE_NOTICE"]["SCAM_RISK"]
    safe_non_safe = safe_total - cm["SAFE_NOTICE"]["SAFE_NOTICE"]
    norm_total = sum(cm["NORMAL"].values())
    norm_as_scam = cm["NORMAL"]["SCAM_RISK"]

    return {
        "total": n,
        "accuracy": round(correct / max(n, 1), 4),
        "macro_f1": round(sum(f1s) / max(len(f1s), 1), 4),
        "scam_f1": per_class["SCAM_RISK"]["f1"],
        "scam_recall": per_class["SCAM_RISK"]["recall"],
        "scam_precision": per_class["SCAM_RISK"]["precision"],
        "safe_notice_fpr": round(safe_as_scam / max(safe_total, 1), 4),
        "safe_notice_any_error_rate": round(safe_non_safe / max(safe_total, 1), 4),
        "normal_false_scam_rate": round(norm_as_scam / max(norm_total, 1), 4),
        "safe_notice_false_alarms": safe_as_scam,
        "safe_notice_support": safe_total,
        "scam_missed": sum(cm["SCAM_RISK"][o] for o in LABELS if o != "SCAM_RISK"),
        "scam_support": sum(cm["SCAM_RISK"].values()),
        "per_class": per_class,
        "confusion_matrix": cm,
    }


def group_kfold_indices(groups: Sequence[str], k: int = 5, seed: int = 42) -> List[Tuple[List[int], List[int]]]:
    """Ижил template_id-тай жишээнүүдийг заавал нэг фолдод багтааж 5-fold GroupKFold хуваана."""
    rng = random.Random(seed)
    by_group: Dict[str, List[int]] = defaultdict(list)
    for idx, grp in enumerate(groups):
        by_group[grp].append(idx)

    unique_groups = sorted(by_group.keys())
    rng.shuffle(unique_groups)
    folds: List[List[int]] = [[] for _ in range(k)]
    for g_idx, grp in enumerate(unique_groups):
        folds[g_idx % k].extend(by_group[grp])

    splits: List[Tuple[List[int], List[int]]] = []
    for val_f in range(k):
        val_set = set(folds[val_f])
        tr_idx = [i for i in range(len(groups)) if i not in val_set]
        va_idx = folds[val_f]
        splits.append((tr_idx, va_idx))
    return splits


class SafeSMSClassifier:
    """3-үе шаттай болон 4-алхамт оновчлолтой Монгол олон-бичгийн SMS ангилагч."""

    def __init__(
        self,
        name: str,
        vectorizer: SparseTfidfVectorizer,
        clf: SparseMultinomialLogReg,
        bridge: CrossLingualBridge,
        use_lat2cyr: bool = True,
        include_concepts: bool = True,
        include_structural: bool = True,
        tau_low: float = 0.28,
        tau_high: float = 0.62,
        safe_notice_floor: float = 0.42,
        argmax_mode: bool = False,
    ):
        self.name = name
        self.vectorizer = vectorizer
        self.clf = clf
        self.bridge = bridge
        self.use_lat2cyr = use_lat2cyr
        self.include_concepts = include_concepts
        self.include_structural = include_structural
        self.tau_low = tau_low
        self.tau_high = tau_high
        self.safe_notice_floor = safe_notice_floor
        self.argmax_mode = argmax_mode

    def _featurize_one(self, raw_text: str, ext: Optional[EntityExtraction] = None) -> Tuple[EntityExtraction, Dict[int, float]]:
        if ext is None:
            ext = normalize_and_extract(raw_text)
        extra_toks = self.bridge.extract_tokens(
            raw_text,
            ext=ext,
            use_lat2cyr=self.use_lat2cyr,
            include_concepts=self.include_concepts,
            include_structural=self.include_structural,
        )
        x = self.vectorizer.transform_one(ext.masked_text, extra_tokens=extra_toks)
        return ext, x

    def decide_label(self, probs: Dict[str, float]) -> str:
        """Калибраци хийгдсэн босго (τ_high ба safe_notice_floor) эсвэл argmax-аар эцсийн ангилал гаргана."""
        if self.argmax_mode:
            return max(LABELS, key=lambda c: probs.get(c, 0.0))
        p_safe = probs.get("SAFE_NOTICE", 0.0)
        p_scam = probs.get("SCAM_RISK", 0.0)
        if p_scam >= self.tau_high and p_safe < 0.72:
            return "SCAM_RISK"
        if p_safe >= self.safe_notice_floor and p_scam < self.tau_high:
            return "SAFE_NOTICE"
        # Хоёр босгоны хооронд бол SCAM_RISK руу яаран андуурал хийлгүй 2-р шат руу явуулах бусад хамгийн өндөр магадлалыг авна
        non_scam_best = max((c for c in LABELS if c != "SCAM_RISK"), key=lambda c: probs.get(c, 0.0))
        if p_scam >= max(probs.values()) and p_scam >= self.tau_low:
            return "SCAM_RISK" if p_scam >= self.tau_high else non_scam_best
        return max(LABELS, key=lambda c: probs.get(c, 0.0))

    def predict_one(self, raw_text: str, ext: Optional[EntityExtraction] = None) -> MLPrediction:
        t0 = time.perf_counter()
        ext, x = self._featurize_one(raw_text, ext)
        probs = self.clf.predict_proba_one(x)
        p_scam = round(probs.get("SCAM_RISK", 0.0), 4)
        p_safe = round(probs.get("SAFE_NOTICE", 0.0), 4)
        pred_label = self.decide_label(probs)

        top_feats = self.clf.explain_top_features(x, self.vectorizer.inv_vocab, pred_label, top_k=6)
        old_flagged, old_reason = old_keyword_classifier(raw_text)

        routing = False
        reasons: List[str] = []
        if self.tau_low <= p_scam < self.tau_high:
            routing = True
            reasons.append(f"Тодорхойгүй бүс ({self.tau_low:.2f} ≤ SCAM={p_scam:.2f} < {self.tau_high:.2f})")
        elif ext.has_prompt_injection_pattern:
            routing = True
            reasons.append("Prompt Injection тэмдэгт илэрсэн")
        elif ext.otps and pred_label in ("SAFE_NOTICE", "NORMAL"):
            # Нууц код орсон сэжигтэй холимог контекстийг баталгаажуулах
            if p_scam >= 0.14:
                routing = True
                reasons.append("OTP кодтой холимог контекст (хамгаалалт vs залилан нягтлах)")
        if not reasons:
            reasons.append(f"Шат 1 өндөр итгэлтэй ({pred_label}: {probs[pred_label]:.2f})")

        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return MLPrediction(
            predicted_label=pred_label,
            probabilities={k: round(v, 4) for k, v in probs.items()},
            scam_score=p_scam,
            safe_notice_score=p_safe,
            top_features=top_feats,
            old_keyword_flagged=old_flagged,
            old_keyword_reason=old_reason,
            routing_to_tier2=routing,
            routing_reason="; ".join(reasons),
            latency_ms=elapsed,
        )

    def evaluate_rows(self, rows: Sequence[Dict[str, str]]) -> Tuple[Dict, Dict[str, Dict]]:
        y_true: List[str] = []
        y_pred: List[str] = []
        by_script: Dict[str, Tuple[List[str], List[str]]] = defaultdict(lambda: ([], []))
        for r in rows:
            txt = r.get("text") or r.get("text_mn") or ""
            lbl = r["label"]
            script = r.get("script") or "cyrillic"
            ext = normalize_and_extract(txt)
            pred = self.predict_one(txt, ext=ext).predicted_label
            y_true.append(lbl)
            y_pred.append(pred)
            by_script[script][0].append(lbl)
            by_script[script][1].append(pred)

        overall = compute_metrics(y_true, y_pred)
        script_metrics = {
            sc: compute_metrics(yt, yp) for sc, (yt, yp) in sorted(by_script.items())
        }
        return overall, script_metrics

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "name": self.name,
            "use_lat2cyr": self.use_lat2cyr,
            "include_concepts": self.include_concepts,
            "include_structural": self.include_structural,
            "tau_low": self.tau_low,
            "tau_high": self.tau_high,
            "safe_notice_floor": self.safe_notice_floor,
            "argmax_mode": self.argmax_mode,
            "bridge": self.bridge.to_dict(),
            "vectorizer": self.vectorizer.to_dict(),
            "classifier": self.clf.to_dict(),
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)

    @classmethod
    def load(cls, path: Path) -> "SafeSMSClassifier":
        with open(path, encoding="utf-8") as f:
            payload = json.load(f)
        return cls(
            name=payload["name"],
            vectorizer=SparseTfidfVectorizer.from_dict(payload["vectorizer"]),
            clf=SparseMultinomialLogReg.from_dict(payload["classifier"]),
            bridge=CrossLingualBridge.from_dict(payload["bridge"]),
            use_lat2cyr=bool(payload.get("use_lat2cyr", True)),
            include_concepts=bool(payload.get("include_concepts", True)),
            include_structural=bool(payload.get("include_structural", True)),
            tau_low=float(payload.get("tau_low", 0.28)),
            tau_high=float(payload.get("tau_high", 0.62)),
            safe_notice_floor=float(payload.get("safe_notice_floor", 0.42)),
            argmax_mode=bool(payload.get("argmax_mode", False)),
        )


def _prepare_docs(
    rows: Sequence[Dict[str, str]],
    bridge: CrossLingualBridge,
    sample_weight: float,
    use_lat2cyr: bool,
    include_concepts: bool,
    include_structural: bool,
    per_row_weights: Optional[Sequence[float]] = None,
    ext_cache: Optional[Sequence[EntityExtraction]] = None,
) -> Tuple[List[str], List[str], List[List[str]], List[float]]:
    texts: List[str] = []
    labels: List[str] = []
    extras: List[List[str]] = []
    weights: List[float] = []
    for idx, r in enumerate(rows):
        txt = r.get("text") or r.get("text_mn") or ""
        masked = r.get("masked_text") or r.get("masked_mn") or ""
        ext = ext_cache[idx] if ext_cache is not None else normalize_and_extract(txt)
        if not masked:
            masked = ext.masked_text
        texts.append(masked)
        labels.append(r["label"])
        extras.append(
            bridge.extract_tokens(
                txt,
                ext=ext,
                use_lat2cyr=use_lat2cyr,
                include_concepts=include_concepts,
                include_structural=include_structural,
            )
        )
        rw = per_row_weights[idx] if per_row_weights is not None else 1.0
        weights.append(sample_weight * rw)
    return texts, labels, extras, weights


def _fit_from_prepared(
    name: str,
    texts: Sequence[str],
    labels: Sequence[str],
    extras: Sequence[List[str]],
    sample_weights: Sequence[float],
    bridge: CrossLingualBridge,
    use_char_wb: bool,
    char_weight: float,
    use_lat2cyr: bool,
    C: float,
    class_weights: Dict[str, float],
    max_features: int = 8500,
    tau_low: float = 0.28,
    tau_high: float = 0.62,
    safe_notice_floor: float = 0.42,
    argmax_mode: bool = False,
    preextracted_terms: Optional[Sequence[Dict[str, float]]] = None,
    epochs: int = 22,
) -> SafeSMSClassifier:
    vec = SparseTfidfVectorizer(
        use_bigrams=True,
        use_char_wb=use_char_wb,
        char_range=(3, 5),
        char_weight=char_weight,
        min_df=2,
        max_features=max_features,
        sublinear_tf=True,
    )
    if preextracted_terms is not None:
        vec.fit_from_terms(preextracted_terms)
        X_sp = vec.transform_from_terms(preextracted_terms)
    else:
        terms_list = vec.extract_terms_batch(texts, extra_tokens_list=extras)
        vec.fit_from_terms(terms_list)
        X_sp = vec.transform_from_terms(terms_list)
    clf = SparseMultinomialLogReg(
        classes=LABELS,
        C=C,
        class_weights=class_weights,
        epochs=epochs,
        lr=0.28,
    )
    clf.fit(X_sp, labels, n_features=len(vec.vocab), sample_weights=sample_weights)
    model = SafeSMSClassifier(
        name=name,
        vectorizer=vec,
        clf=clf,
        bridge=bridge,
        use_lat2cyr=use_lat2cyr,
        include_concepts=True,
        include_structural=True,
        tau_low=tau_low,
        tau_high=tau_high,
        safe_notice_floor=safe_notice_floor,
        argmax_mode=argmax_mode,
    )
    return model


def _argmax_pred(probs: Dict[str, float]) -> str:
    return max(LABELS, key=lambda c: probs.get(c, 0.0))


def _calibrated_pred(probs: Dict[str, float], tau_low: float, tau_high: float, safe_floor: float) -> str:
    p_safe = probs.get("SAFE_NOTICE", 0.0)
    p_scam = probs.get("SCAM_RISK", 0.0)
    if p_scam >= tau_high and p_safe < 0.72:
        return "SCAM_RISK"
    if p_safe >= safe_floor and p_scam < tau_high:
        return "SAFE_NOTICE"
    non_scam_best = max((c for c in LABELS if c != "SCAM_RISK"), key=lambda c: probs.get(c, 0.0))
    if p_scam >= max(probs.values()) and p_scam < tau_high:
        return non_scam_best
    return max(LABELS, key=lambda c: probs.get(c, 0.0))


def train_and_calibrate_all(force: bool = True) -> Dict:
    """
    3-үе шаттай cross-lingual сургалт болон 4-алхамт оновчлолыг (mn_test_locked руу ОГТ харалгүй) гүйцэтгэж
    бүх завсрын болон эцсийн моделийг `models/` хавтсанд хадгална.
    """
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    foreign_rows = load_csv_rows(PROCESSED_DIR / "foreign_clean.csv")
    mongguard_rows = load_csv_rows(PROCESSED_DIR / "mongguard_mn_clean.csv")
    mn_train = load_csv_rows(PROCESSED_DIR / "mn_train.csv")
    mn_val = load_csv_rows(PROCESSED_DIR / "mn_val.csv")

    mn_train_cyr_pairs = [(i, r) for i, r in enumerate(mn_train) if r.get("script") == "cyrillic"]
    mn_train_cyr = [r for _, r in mn_train_cyr_pairs]
    bridge = CrossLingualBridge.learn_from_mongguard(PROCESSED_DIR / "mongguard_mn_clean.csv")

    print(f"[Train] Foreign={len(foreign_rows)}, MongGuard_MN={len(mongguard_rows)}, MN_train={len(mn_train)}, MN_val={len(mn_val)}")
    fc_ext = [normalize_and_extract(r.get("text") or "") for r in foreign_rows]
    mg_ext = [normalize_and_extract(r.get("text_mn") or r.get("text") or "") for r in mongguard_rows]
    tr_ext = [normalize_and_extract(r.get("text") or "") for r in mn_train]
    tr_cyr_ext = [tr_ext[i] for i, _ in mn_train_cyr_pairs]

    progression: Dict[str, Dict] = {}

    # ── Stage 1: Foreign Zero-Shot ──
    t1_txt, t1_lbl, t1_ext, t1_w = _prepare_docs(foreign_rows, bridge, 1.0, use_lat2cyr=False, include_concepts=True, include_structural=True, ext_cache=fc_ext)
    m_stage1 = _fit_from_prepared(
        "Stage 1: Foreign Zero-Shot",
        t1_txt, t1_lbl, t1_ext, t1_w, bridge,
        use_char_wb=False, char_weight=0.0, use_lat2cyr=False,
        C=1.5, class_weights={"NORMAL": 1.0, "SAFE_NOTICE": 1.6, "PROMO_SPAM": 1.2, "SCAM_RISK": 1.6},
        max_features=7500, argmax_mode=True,
    )
    m_stage1.save(MODELS_DIR / "safesms_stage1.json")
    v1, v1_s = m_stage1.evaluate_rows(mn_val)
    progression["stage1_foreign_zero_shot"] = {"val_overall": v1, "val_by_script": v1_s}
    print(f"[Stage 1] Val Macro-F1={v1['macro_f1']} SCAM-F1={v1['scam_f1']} SAFE-FPR={v1['safe_notice_fpr']}")

    # ── Stage 2: +MN Cyrillic ──
    ext_f = _prepare_docs(foreign_rows, bridge, 0.25, use_lat2cyr=False, include_concepts=True, include_structural=True, ext_cache=fc_ext)
    ext_m = _prepare_docs(mongguard_rows, bridge, 0.35, use_lat2cyr=False, include_concepts=True, include_structural=True, ext_cache=mg_ext)
    ext_c = _prepare_docs(mn_train_cyr, bridge, 3.5, use_lat2cyr=False, include_concepts=True, include_structural=True, ext_cache=tr_cyr_ext)
    m_stage2 = _fit_from_prepared(
        "Stage 2: +MN Cyrillic",
        ext_f[0] + ext_m[0] + ext_c[0],
        ext_f[1] + ext_m[1] + ext_c[1],
        ext_f[2] + ext_m[2] + ext_c[2],
        ext_f[3] + ext_m[3] + ext_c[3],
        bridge,
        use_char_wb=False, char_weight=0.0, use_lat2cyr=False,
        C=1.5, class_weights={"NORMAL": 1.0, "SAFE_NOTICE": 1.5, "PROMO_SPAM": 1.1, "SCAM_RISK": 1.5},
        max_features=8000, argmax_mode=True,
    )
    m_stage2.save(MODELS_DIR / "safesms_stage2.json")
    v2, v2_s = m_stage2.evaluate_rows(mn_val)
    progression["stage2_mn_cyrillic"] = {"val_overall": v2, "val_by_script": v2_s}
    print(f"[Stage 2] Val Macro-F1={v2['macro_f1']} SCAM-F1={v2['scam_f1']} SAFE-FPR={v2['safe_notice_fpr']}")

    # ── Stage 3 Base / Opt 1 (Default): +MN Latin & Char TF-IDF ──
    f3 = _prepare_docs(foreign_rows, bridge, 0.25, use_lat2cyr=True, include_concepts=True, include_structural=True, ext_cache=fc_ext)
    m3 = _prepare_docs(mongguard_rows, bridge, 0.35, use_lat2cyr=True, include_concepts=True, include_structural=True, ext_cache=mg_ext)
    n3 = _prepare_docs(mn_train, bridge, 3.5, use_lat2cyr=True, include_concepts=True, include_structural=True, ext_cache=tr_ext)

    ext_all_texts = f3[0] + m3[0]
    ext_all_lbls = f3[1] + m3[1]
    ext_all_feats = f3[2] + m3[2]
    ext_all_w = f3[3] + m3[3]

    proto_vec = SparseTfidfVectorizer(use_bigrams=True, use_char_wb=True, char_range=(3, 5), min_df=2, max_features=9000)
    ext_terms = proto_vec.extract_terms_batch(ext_all_texts, extra_tokens_list=ext_all_feats)
    n3_terms = proto_vec.extract_terms_batch(n3[0], extra_tokens_list=n3[2])
    all_terms_s3 = ext_terms + n3_terms

    m_opt1 = _fit_from_prepared(
        "Opt 1: Stage 3 Default",
        ext_all_texts + n3[0],
        ext_all_lbls + n3[1],
        ext_all_feats + n3[2],
        ext_all_w + n3[3],
        bridge,
        use_char_wb=True, char_weight=0.55, use_lat2cyr=True,
        C=1.0, class_weights={"NORMAL": 1.0, "SAFE_NOTICE": 1.0, "PROMO_SPAM": 1.0, "SCAM_RISK": 1.0},
        max_features=9000, argmax_mode=True, preextracted_terms=all_terms_s3, epochs=22,
    )
    m_opt1.save(MODELS_DIR / "safesms_opt1.json")
    vo1, vo1_s = m_opt1.evaluate_rows(mn_val)
    progression["opt1_default"] = {"val_overall": vo1, "val_by_script": vo1_s}
    print(f"[Opt 1 / Stage 3 Default] Val Macro-F1={vo1['macro_f1']} SCAM-F1={vo1['scam_f1']} SAFE-FPR={vo1['safe_notice_fpr']}", flush=True)

    # ── Opt 2: Cost-Sensitive Class Weighting ──
    cw_opt2 = {"NORMAL": 1.0, "SAFE_NOTICE": 2.4, "PROMO_SPAM": 1.05, "SCAM_RISK": 1.7}
    m_opt2 = _fit_from_prepared(
        "Opt 2: Cost-Sensitive Class Weighting",
        ext_all_texts + n3[0],
        ext_all_lbls + n3[1],
        ext_all_feats + n3[2],
        ext_all_w + n3[3],
        bridge,
        use_char_wb=True, char_weight=0.55, use_lat2cyr=True,
        C=1.5, class_weights=cw_opt2,
        max_features=9000, argmax_mode=True, preextracted_terms=all_terms_s3, epochs=22,
    )
    m_opt2.save(MODELS_DIR / "safesms_opt2.json")
    vo2, vo2_s = m_opt2.evaluate_rows(mn_val)
    progression["opt2_cost_sensitive"] = {"val_overall": vo2, "val_by_script": vo2_s}
    print(f"[Opt 2] Val Macro-F1={vo2['macro_f1']} SCAM-F1={vo2['scam_f1']} SAFE-FPR={vo2['safe_notice_fpr']}", flush=True)

    # ── Opt 3: 5-Fold GroupKFold Hyperparameter Search (strictly on mn_train grouped by template_id) ──
    # Дотоод CV фолд дотор гадаад NORMAL олонлогийн 1/3 түүврийг 3x жинтэй ашиглаж хурдыг 2x өсгөнө (эцсийн бүх модель 100% дата ашиглана)
    cv_ext_lbls, cv_ext_w, cv_ext_terms = [], [], []
    norm_seen = 0
    for lbl, w, tdict in zip(ext_all_lbls, ext_all_w, ext_terms):
        if lbl != "NORMAL":
            cv_ext_lbls.append(lbl)
            cv_ext_w.append(w)
            cv_ext_terms.append(tdict)
        else:
            if norm_seen % 3 == 0:
                cv_ext_lbls.append(lbl)
                cv_ext_w.append(w * 3.0)
                cv_ext_terms.append(tdict)
            norm_seen += 1

    gkf_splits = group_kfold_indices([r["template_id"] for r in mn_train], k=5, seed=42)
    grid = [
        {"C": 0.85, "char_w": 0.50, "cw": {"NORMAL": 1.0, "SAFE_NOTICE": 2.4, "PROMO_SPAM": 1.05, "SCAM_RISK": 1.5}},
        {"C": 1.35, "char_w": 0.55, "cw": {"NORMAL": 1.0, "SAFE_NOTICE": 2.6, "PROMO_SPAM": 1.05, "SCAM_RISK": 1.6}},
        {"C": 2.00, "char_w": 0.60, "cw": {"NORMAL": 1.0, "SAFE_NOTICE": 2.8, "PROMO_SPAM": 1.05, "SCAM_RISK": 1.65}},
    ]
    best_cfg = grid[0]
    best_oof_score = -999.0
    best_oof_probs: List[Dict[str, float]] = [{} for _ in range(len(mn_train))]
    grid_summary = []

    for cfg in grid:
        oof_probs: List[Dict[str, float]] = [{} for _ in range(len(mn_train))]
        oof_preds = [""] * len(mn_train)
        for tr_idx, va_idx in gkf_splits:
            tr_lbls = cv_ext_lbls + [n3[1][i] for i in tr_idx]
            tr_w = cv_ext_w + [n3[3][i] for i in tr_idx]
            tr_terms = cv_ext_terms + [n3_terms[i] for i in tr_idx]

            fold_model = _fit_from_prepared(
                "fold_tmp", (), tr_lbls, (), tr_w, bridge,
                use_char_wb=True, char_weight=cfg["char_w"], use_lat2cyr=True,
                C=cfg["C"], class_weights=cfg["cw"], max_features=6500, argmax_mode=True,
                preextracted_terms=tr_terms, epochs=14,
            )
            for i in va_idx:
                x_val = fold_model.vectorizer.transform_one_from_terms(n3_terms[i])
                p = fold_model.clf.predict_proba_one(x_val)
                oof_probs[i] = p
                oof_preds[i] = _argmax_pred(p)

        oof_m = compute_metrics([r["label"] for r in mn_train], oof_preds)
        obj = oof_m["scam_f1"] + 0.6 * oof_m["macro_f1"] - 3.0 * oof_m["safe_notice_fpr"] - 12.0 * max(0.0, oof_m["safe_notice_fpr"] - 0.01)
        grid_summary.append({
            "C": cfg["C"],
            "char_weight": cfg["char_w"],
            "safe_weight": cfg["cw"]["SAFE_NOTICE"],
            "scam_weight": cfg["cw"]["SCAM_RISK"],
            "oof_macro_f1": oof_m["macro_f1"],
            "oof_scam_f1": oof_m["scam_f1"],
            "oof_safe_fpr": oof_m["safe_notice_fpr"],
            "objective": round(obj, 4),
        })
        if obj > best_oof_score:
            best_oof_score = obj
            best_cfg = cfg
            best_oof_probs = oof_probs

    m_opt3 = _fit_from_prepared(
        "Opt 3: GroupKFold Hyperparam Tuned",
        ext_all_texts + n3[0],
        ext_all_lbls + n3[1],
        ext_all_feats + n3[2],
        ext_all_w + n3[3],
        bridge,
        use_char_wb=True, char_weight=best_cfg["char_w"], use_lat2cyr=True,
        C=best_cfg["C"], class_weights=best_cfg["cw"],
        max_features=9000, argmax_mode=True, preextracted_terms=all_terms_s3, epochs=22,
    )
    m_opt3.save(MODELS_DIR / "safesms_opt3.json")
    vo3, vo3_s = m_opt3.evaluate_rows(mn_val)
    progression["opt3_groupkfold_tuned"] = {
        "best_config": best_cfg,
        "grid_search": grid_summary,
        "val_overall": vo3,
        "val_by_script": vo3_s,
    }
    print(f"[Opt 3] Best C={best_cfg['C']} Val Macro-F1={vo3['macro_f1']} SCAM-F1={vo3['scam_f1']} SAFE-FPR={vo3['safe_notice_fpr']}", flush=True)

    # ── Opt 4: v2 Train-Only Hard-Negative Upweighting + OOF/Val Dual-Threshold Calibration ──
    hard_row_mults: List[float] = []
    hard_count = 0
    for i, r in enumerate(mn_train):
        p = best_oof_probs[i]
        pred = _argmax_pred(p)
        lbl = r["label"]
        mult = 1.0
        if lbl in ("SAFE_NOTICE", "NORMAL") and (pred == "SCAM_RISK" or p.get("SCAM_RISK", 0.0) >= 0.22):
            mult = 2.6
            hard_count += 1
        elif lbl == "SCAM_RISK" and pred != "SCAM_RISK":
            mult = 1.8
            hard_count += 1
        hard_row_mults.append(mult)

    n4 = _prepare_docs(
        mn_train, bridge, 3.5, use_lat2cyr=True, include_concepts=True,
        include_structural=True, per_row_weights=hard_row_mults, ext_cache=tr_ext,
    )

    oof_probs_v2: List[Dict[str, float]] = [{} for _ in range(len(mn_train))]
    for tr_idx, va_idx in gkf_splits:
        fold_m4 = _fit_from_prepared(
            "fold_v2",
            (),
            cv_ext_lbls + [n4[1][i] for i in tr_idx],
            (),
            cv_ext_w + [n4[3][i] for i in tr_idx],
            bridge,
            use_char_wb=True, char_weight=best_cfg["char_w"], use_lat2cyr=True,
            C=best_cfg["C"], class_weights=best_cfg["cw"], max_features=6500, argmax_mode=True,
            preextracted_terms=cv_ext_terms + [n3_terms[i] for i in tr_idx], epochs=14,
        )
        for i in va_idx:
            x_val = fold_m4.vectorizer.transform_one_from_terms(n3_terms[i])
            oof_probs_v2[i] = fold_m4.clf.predict_proba_one(x_val)

    # Эцсийн Opt 4 моделийг сургаад, Val SAFE_NOTICE FPR <= 1% ба OOF+Val F1 хамгийн өндөр (tau_high, safe_floor) сонгоно
    m_opt4 = _fit_from_prepared(
        "Opt 4: Dual-Threshold Calibrated + Hard-Neg v2",
        ext_all_texts + n4[0],
        ext_all_lbls + n4[1],
        ext_all_feats + n4[2],
        ext_all_w + n4[3],
        bridge,
        use_char_wb=True, char_weight=best_cfg["char_w"], use_lat2cyr=True,
        C=best_cfg["C"], class_weights=best_cfg["cw"],
        max_features=9000,
        tau_low=0.24,
        tau_high=0.60,
        safe_notice_floor=0.28,
        argmax_mode=False,
        preextracted_terms=all_terms_s3,
        epochs=24,
    )
    val_probs_v2 = [m_opt4.clf.predict_proba_one(m_opt4._featurize_one(r["text"])[1]) for r in mn_val]
    oof_true = [r["label"] for r in mn_train]
    val_true = [r["label"] for r in mn_val]

    best_tau_high = 0.60
    best_safe_floor = 0.28
    best_feasible_score = -999.0
    best_fallback_score = -999.0
    found_feasible = False

    for th in [0.48, 0.52, 0.56, 0.60, 0.66, 0.72]:
        for sf in [0.24, 0.30, 0.36]:
            oof_p = [_calibrated_pred(p, 0.24, th, sf) for p in oof_probs_v2]
            val_p = [_calibrated_pred(p, 0.24, th, sf) for p in val_probs_v2]
            cm_oof = compute_metrics(oof_true, oof_p)
            cm_val = compute_metrics(val_true, val_p)
            avg_scam_f1 = 0.4 * cm_oof["scam_f1"] + 0.6 * cm_val["scam_f1"]
            avg_macro = 0.4 * cm_oof["macro_f1"] + 0.6 * cm_val["macro_f1"]
            raw_obj = avg_scam_f1 + 0.6 * avg_macro - 2.0 * cm_oof["safe_notice_fpr"]
            if cm_val["safe_notice_fpr"] <= 0.01:
                if raw_obj > best_feasible_score:
                    found_feasible = True
                    best_feasible_score = raw_obj
                    best_tau_high = th
                    best_safe_floor = sf
            elif not found_feasible:
                pen_obj = raw_obj - 50.0 * max(0.0, cm_val["safe_notice_fpr"] - 0.01)
                if pen_obj > best_fallback_score:
                    best_fallback_score = pen_obj
                    best_tau_high = th
                    best_safe_floor = sf

    best_tau_low = 0.24
    m_opt4.tau_low = best_tau_low
    m_opt4.tau_high = best_tau_high
    m_opt4.safe_notice_floor = best_safe_floor
    m_opt4.save(MODELS_DIR / "safesms_stage3.json")
    vo4, vo4_s = m_opt4.evaluate_rows(mn_val)
    oof_v2_m = compute_metrics(oof_true, [_calibrated_pred(p, best_tau_low, best_tau_high, best_safe_floor) for p in oof_probs_v2])
    progression["opt4_calibrated_final"] = {
        "hard_negatives_upweighted_train_only": hard_count,
        "tau_low": best_tau_low,
        "tau_high": best_tau_high,
        "safe_notice_floor": best_safe_floor,
        "oof_metrics": oof_v2_m,
        "val_overall": vo4,
        "val_by_script": vo4_s,
    }
    print(
        f"[Opt 4 Final] tau_low={best_tau_low} tau_high={best_tau_high} safe_floor={best_safe_floor} | "
        f"Val Macro-F1={vo4['macro_f1']} SCAM-F1={vo4['scam_f1']} SAFE-FPR={vo4['safe_notice_fpr']}"
    )

    prog_path = MODELS_DIR / "training_progression.json"
    with open(prog_path, "w", encoding="utf-8") as f:
        json.dump(progression, f, ensure_ascii=False, indent=2)
    return progression


if __name__ == "__main__":
    train_and_calibrate_all(force=True)
