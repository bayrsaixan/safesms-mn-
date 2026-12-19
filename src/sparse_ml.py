from __future__ import annotations

import math
import re
from collections import Counter
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

WORD_TOK_RE = re.compile(r"\[[a-z_]+\]|[a-zа-яөүё0-9]+")


def _extract_doc_terms(
    text: str,
    use_bigrams: bool = True,
    use_char_wb: bool = False,
    char_range: Tuple[int, int] = (3, 5),
    char_weight: float = 0.65,
    extra_tokens: Sequence[str] = (),
) -> Dict[str, float]:
    """
    Спарс терм давтамжийн (term -> raw tf) толь буцаана.
    Word unigram/bigram + (сонголтоор) char_wb 3-5 n-gram + бүтэц/концепц токенууд.
    """
    counts: Dict[str, float] = {}
    lower = (text or "").lower()
    words = WORD_TOK_RE.findall(lower)

    for w in words:
        key = f"w:{w}"
        counts[key] = counts.get(key, 0.0) + 1.0

    if use_bigrams and len(words) > 1:
        for i in range(len(words) - 1):
            key = f"bg:{words[i]}_{words[i + 1]}"
            counts[key] = counts.get(key, 0.0) + 0.85

    if use_char_wb:
        lo, hi = char_range
        for w in words:
            if w.startswith("[") or len(w) < 2:
                continue
            padded = f"<{w}>"
            L = len(padded)
            for n in range(lo, hi + 1):
                if L < n:
                    continue
                for i in range(L - n + 1):
                    key = f"c:{padded[i:i + n]}"
                    counts[key] = counts.get(key, 0.0) + char_weight

    for tok in extra_tokens:
        if tok:
            counts[tok] = counts.get(tok, 0.0) + 1.0

    return counts


class SparseTfidfVectorizer:
    """Pure Python 3.12 TF-IDF векторизатор (sublinear_tf + smooth IDF + L2 norm + JSON serialization)."""

    def __init__(
        self,
        use_bigrams: bool = True,
        use_char_wb: bool = False,
        char_range: Tuple[int, int] = (3, 5),
        char_weight: float = 0.65,
        min_df: int = 2,
        max_features: int = 10000,
        sublinear_tf: bool = True,
    ):
        self.use_bigrams = use_bigrams
        self.use_char_wb = use_char_wb
        self.char_range = char_range
        self.char_weight = char_weight
        self.min_df = min_df
        self.max_features = max_features
        self.sublinear_tf = sublinear_tf
        self.vocab: Dict[str, int] = {}
        self.idf: List[float] = []
        self.inv_vocab: List[str] = []

    def extract_terms_batch(
        self,
        texts: Sequence[str],
        extra_tokens_list: Optional[Sequence[Sequence[str]]] = None,
    ) -> List[Dict[str, float]]:
        out: List[Dict[str, float]] = []
        for idx, txt in enumerate(texts):
            ext_toks = extra_tokens_list[idx] if extra_tokens_list is not None else ()
            out.append(
                _extract_doc_terms(
                    txt,
                    use_bigrams=self.use_bigrams,
                    use_char_wb=self.use_char_wb,
                    char_range=self.char_range,
                    char_weight=1.0,
                    extra_tokens=ext_toks,
                )
            )
        return out

    def fit_from_terms(self, terms_list: Sequence[Dict[str, float]]) -> "SparseTfidfVectorizer":
        n_docs = len(terms_list)
        df: Counter = Counter()
        for terms in terms_list:
            for term in terms:
                df[term] += 1

        # Дотоод концепц болон бүтцийн токенуудыг min_df >= 1 бол заавал хадгална
        kept: List[Tuple[str, int]] = []
        for term, cnt in df.items():
            is_special = term.startswith(("struct:", "concept:", "l2c:", "stem:"))
            eff_min = 1 if is_special else self.min_df
            if cnt >= eff_min:
                kept.append((term, cnt))

        kept.sort(key=lambda kv: (-1 if kv[0].startswith(("struct:", "concept:")) else 0, -kv[1], kv[0]))
        if self.max_features and len(kept) > self.max_features:
            kept = kept[:self.max_features]

        self.vocab = {}
        self.idf = []
        self.inv_vocab = []
        for idx, (term, cnt) in enumerate(kept):
            self.vocab[term] = idx
            self.inv_vocab.append(term)
            self.idf.append(math.log((1.0 + n_docs) / (1.0 + cnt)) + 1.0)
        return self

    def transform_one_from_terms(self, terms: Dict[str, float]) -> Dict[int, float]:
        vocab = self.vocab
        idf = self.idf
        sublinear = self.sublinear_tf
        cw = self.char_weight

        vec: Dict[int, float] = {}
        norm_sq = 0.0
        log = math.log
        for term, base_tf in terms.items():
            fid = vocab.get(term)
            if fid is None:
                continue
            raw_tf = base_tf * cw if term.startswith("c:") else base_tf
            tf_val = max(0.0, 1.0 + log(raw_tf)) if (sublinear and raw_tf > 0.0) else raw_tf
            w = tf_val * idf[fid]
            vec[fid] = w
            norm_sq += w * w

        if norm_sq > 0.0:
            inv_norm = 1.0 / math.sqrt(norm_sq)
            for fid in vec:
                vec[fid] *= inv_norm
        return vec

    def transform_from_terms(self, terms_list: Sequence[Dict[str, float]]) -> List[Dict[int, float]]:
        return [self.transform_one_from_terms(t) for t in terms_list]

    def fit(
        self,
        texts: Sequence[str],
        extra_tokens_list: Optional[Sequence[Sequence[str]]] = None,
    ) -> "SparseTfidfVectorizer":
        terms_list = self.extract_terms_batch(texts, extra_tokens_list)
        return self.fit_from_terms(terms_list)

    def transform_one(
        self,
        text: str,
        extra_tokens: Sequence[str] = (),
    ) -> Dict[int, float]:
        terms = _extract_doc_terms(
            text,
            use_bigrams=self.use_bigrams,
            use_char_wb=self.use_char_wb,
            char_range=self.char_range,
            char_weight=1.0,
            extra_tokens=extra_tokens,
        )
        return self.transform_one_from_terms(terms)

    def transform(
        self,
        texts: Sequence[str],
        extra_tokens_list: Optional[Sequence[Sequence[str]]] = None,
    ) -> List[Dict[int, float]]:
        out: List[Dict[int, float]] = []
        for idx, txt in enumerate(texts):
            ext_toks = extra_tokens_list[idx] if extra_tokens_list is not None else ()
            out.append(self.transform_one(txt, ext_toks))
        return out

    def to_dict(self) -> Dict:
        return {
            "use_bigrams": self.use_bigrams,
            "use_char_wb": self.use_char_wb,
            "char_range": list(self.char_range),
            "char_weight": self.char_weight,
            "min_df": self.min_df,
            "max_features": self.max_features,
            "sublinear_tf": self.sublinear_tf,
            "vocab": self.vocab,
            "idf": [round(x, 6) for x in self.idf],
        }

    @classmethod
    def from_dict(cls, data: Dict) -> "SparseTfidfVectorizer":
        obj = cls(
            use_bigrams=bool(data.get("use_bigrams", True)),
            use_char_wb=bool(data.get("use_char_wb", False)),
            char_range=tuple(data.get("char_range", [3, 5])),  # type: ignore[arg-type]
            char_weight=float(data.get("char_weight", 0.65)),
            min_df=int(data.get("min_df", 2)),
            max_features=int(data.get("max_features", 10000)),
            sublinear_tf=bool(data.get("sublinear_tf", True)),
        )
        obj.vocab = {str(k): int(v) for k, v in data["vocab"].items()}
        obj.idf = [float(x) for x in data["idf"]]
        inv = [""] * len(obj.vocab)
        for term, idx in obj.vocab.items():
            inv[idx] = term
        obj.inv_vocab = inv
        return obj


class SparseMultinomialLogReg:
    """
    Pure Python 3.12 L2-regularized Cost-Sensitive Multinomial Logistic Regression.
    Full-batch Adam optimizer on normalized sparse TF-IDF vectors (deterministic, fast, convex).
    """

    def __init__(
        self,
        classes: Sequence[str],
        C: float = 2.0,
        class_weights: Optional[Dict[str, float]] = None,
        epochs: int = 24,
        lr: float = 0.26,
    ):
        self.classes: List[str] = list(classes)
        self.class_to_idx: Dict[str, int] = {c: i for i, c in enumerate(self.classes)}
        self.C = C
        self.class_weights: Dict[str, float] = dict(class_weights or {c: 1.0 for c in self.classes})
        self.epochs = epochs
        self.lr = lr
        self.n_features: int = 0
        self.weights: List[List[float]] = []
        self.bias: List[float] = []

    def fit(
        self,
        X_sparse: Sequence[Dict[int, float]],
        y_labels: Sequence[str],
        n_features: int,
        sample_weights: Optional[Sequence[float]] = None,
    ) -> "SparseMultinomialLogReg":
        K = len(self.classes)
        V = n_features
        self.n_features = V
        W = [[0.0] * V for _ in range(K)]
        b = [0.0] * K

        # Adam moments
        mW = [[0.0] * V for _ in range(K)]
        vW = [[0.0] * V for _ in range(K)]
        mb = [0.0] * K
        vb = [0.0] * K

        packed_X = [tuple(x.items()) for x in X_sparse]
        active_set = set()
        for items in packed_X:
            for fid, _ in items:
                active_set.add(fid)
        active_fids = sorted(active_set)

        y_idx = [self.class_to_idx[lbl] for lbl in y_labels]
        eff_weights: List[float] = []
        total_weight = 0.0
        cw_lookup = [self.class_weights.get(c, 1.0) for c in self.classes]
        for i, yi in enumerate(y_idx):
            sw = sample_weights[i] if sample_weights is not None else 1.0
            ew = sw * cw_lookup[yi]
            eff_weights.append(ew)
            total_weight += ew
        inv_total = 1.0 / max(total_weight, 1e-9)
        l2_coef = 1.0 / max(self.C * len(X_sparse), 1e-6)

        beta1 = 0.9
        beta2 = 0.999
        eps = 1e-8
        lr = self.lr
        exp = math.exp
        sqrt = math.sqrt

        for step in range(1, self.epochs + 1):
            gW = [[0.0] * V for _ in range(K)]
            gb = [0.0] * K

            if K == 4:
                W0, W1, W2, W3 = W
                g0, g1, g2, g3 = gW
                b0, b1, b2, b3 = b
                gb0 = gb1 = gb2 = gb3 = 0.0
                for row_idx, items in enumerate(packed_X):
                    yi = y_idx[row_idx]
                    ew = eff_weights[row_idx] * inv_total
                    l0, l1, l2, l3 = b0, b1, b2, b3
                    for fid, val in items:
                        l0 += W0[fid] * val
                        l1 += W1[fid] * val
                        l2 += W2[fid] * val
                        l3 += W3[fid] * val

                    mx = max(l0, l1, l2, l3)
                    e0 = exp(l0 - mx)
                    e1 = exp(l1 - mx)
                    e2 = exp(l2 - mx)
                    e3 = exp(l3 - mx)
                    inv_sum = 1.0 / (e0 + e1 + e2 + e3)

                    d0 = (e0 * inv_sum - (1.0 if yi == 0 else 0.0)) * ew
                    d1 = (e1 * inv_sum - (1.0 if yi == 1 else 0.0)) * ew
                    d2 = (e2 * inv_sum - (1.0 if yi == 2 else 0.0)) * ew
                    d3 = (e3 * inv_sum - (1.0 if yi == 3 else 0.0)) * ew
                    gb0 += d0
                    gb1 += d1
                    gb2 += d2
                    gb3 += d3
                    for fid, val in items:
                        g0[fid] += d0 * val
                        g1[fid] += d1 * val
                        g2[fid] += d2 * val
                        g3[fid] += d3 * val
                gb = [gb0, gb1, gb2, gb3]
            else:
                for row_idx, items in enumerate(packed_X):
                    yi = y_idx[row_idx]
                    ew = eff_weights[row_idx] * inv_total
                    logits = list(b)
                    for fid, val in items:
                        for c in range(K):
                            logits[c] += W[c][fid] * val

                    max_lg = max(logits)
                    exps = [exp(lg - max_lg) for lg in logits]
                    inv_sum = 1.0 / sum(exps)
                    for c in range(K):
                        diff = (exps[c] * inv_sum - (1.0 if c == yi else 0.0)) * ew
                        gb[c] += diff
                        gc = gW[c]
                        for fid, val in items:
                            gc[fid] += diff * val

            bc1 = 1.0 - beta1 ** step
            bc2 = 1.0 - beta2 ** step
            step_lr = lr * sqrt(bc2) / bc1

            for c in range(K):
                mb[c] = beta1 * mb[c] + (1.0 - beta1) * gb[c]
                vb[c] = beta2 * vb[c] + (1.0 - beta2) * (gb[c] * gb[c])
                b[c] -= step_lr * mb[c] / (sqrt(vb[c]) + eps)

                Wc = W[c]
                gc = gW[c]
                mc = mW[c]
                vc = vW[c]
                for j in active_fids:
                    grad = gc[j] + l2_coef * Wc[j]
                    mc[j] = beta1 * mc[j] + (1.0 - beta1) * grad
                    vc[j] = beta2 * vc[j] + (1.0 - beta2) * (grad * grad)
                    Wc[j] -= step_lr * mc[j] / (sqrt(vc[j]) + eps)

        self.weights = W
        self.bias = b
        return self

    def predict_proba_one(self, x: Dict[int, float]) -> Dict[str, float]:
        K = len(self.classes)
        logits = [self.bias[c] for c in range(K)]
        W = self.weights
        for fid, val in x.items():
            for c in range(K):
                logits[c] += W[c][fid] * val
        max_lg = max(logits)
        exps = [math.exp(lg - max_lg) for lg in logits]
        s = sum(exps)
        return {self.classes[c]: exps[c] / s for c in range(K)}

    def predict_proba(self, X_sparse: Sequence[Dict[int, float]]) -> List[Dict[str, float]]:
        return [self.predict_proba_one(x) for x in X_sparse]

    def explain_top_features(
        self,
        x: Dict[int, float],
        inv_vocab: Sequence[str],
        target_class: str,
        top_k: int = 6,
    ) -> List[Dict[str, object]]:
        c_idx = self.class_to_idx[target_class]
        Wc = self.weights[c_idx]
        contribs: List[Tuple[float, str]] = []
        for fid, val in x.items():
            score = Wc[fid] * val
            if abs(score) > 0.02:
                contribs.append((score, inv_vocab[fid]))
        contribs.sort(key=lambda t: abs(t[0]), reverse=True)
        return [{"feature": name, "weight": round(score, 4)} for score, name in contribs[:top_k]]

    def to_dict(self) -> Dict:
        # Зай хэмнэх үүднээс тэг болон 1e-6 жинг хадгалахдаа дугуйлна
        return {
            "classes": self.classes,
            "C": self.C,
            "class_weights": self.class_weights,
            "epochs": self.epochs,
            "lr": self.lr,
            "n_features": self.n_features,
            "bias": [round(x, 6) for x in self.bias],
            "weights": [[round(x, 5) for x in row] for row in self.weights],
        }

    @classmethod
    def from_dict(cls, data: Dict) -> "SparseMultinomialLogReg":
        obj = cls(
            classes=data["classes"],
            C=float(data["C"]),
            class_weights=data.get("class_weights"),
            epochs=int(data.get("epochs", 38)),
            lr=float(data.get("lr", 0.22)),
        )
        obj.n_features = int(data["n_features"])
        obj.bias = [float(x) for x in data["bias"]]
        obj.weights = [[float(x) for x in row] for row in data["weights"]]
        return obj
