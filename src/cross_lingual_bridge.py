from __future__ import annotations

import csv
import math
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from src.normalizer import normalize_and_extract
from src.schema import EntityExtraction

TOKEN_RE = re.compile(r"\[[A-Z_]+\]|[a-zа-яөүё0-9]+")

# Домэйн-хуурамч шинж чанартай болон албан ёсны холбоосууд
SUSPICIOUS_URL_RE = re.compile(
    r"(?i)(?:\.(?:top|xyz|cc|vip|info|tk|buzz|click|club|site|online)\b|"
    r"bit\.ly|bit\.do|tinyurl|smsg\.io|-verify|-secure|-auth|-pay\b|torguuli|gol0mt|tdbm-)"
)
OFFICIAL_URL_RE = re.compile(
    r"(?i)(?:khanbank\.com|golomtbank\.com|tdbm\.mn|statebank\.mn|"
    r"num\.edu\.mn|must\.edu\.mn|ufe\.edu\.mn|mongolpost\.mn|ubedn\.mn|e-mongolia\.mn)(?:/|$)"
)
HOTLINE_RE = re.compile(r"\b(?:1800|1900)\d{4}\b")

PROTECTIVE_RE = re.compile(
    r"(?i)(?:хэнд\s*ч\s*(?:бүү|битгий)|бусдад\s*(?:бүү|битгий|хуваалцаж\s*болохгүй|дамжуулж\s*болохгүй)|"
    r"хэзээ\s*ч\s*(?:бүү\s*задруул|код\s*асуудаггүй)|ажилтан\s*(?:хэзээ\s*ч\s*)?код\s*асуудаггүй|"
    r"(?:хэлэх|дамжуулах|задруулах)\s*хориотой|(?:дамжуулж|хуваалцаж|задруулж|хэлж)\s*болохгүй|"
    r"бүү\s*(?:хэл|дамжуул|задруул|өг)|"
    r"(?:хэрэв\s*)?та\s*(?:биш|хийгээгүй|өөрчлөөгүй|зөвшөөрөөгүй)\s*бол|"
    r"лавлах\s*(?:утас|1\d{3})|банкны\s*салбарт\s*хандана\s*уу|(?:1800|1900)[\s\-]?\d{4}[^\n]{0,20}залгана\s*уу|"
    r"зарлага\s*гарлаа|орлого\s*орлоо|хасагдлаа|суутгагдлаа|суутгав|цэнэглэгдлээ|дансанд\s*(?:шилжлээ|орлоо|бүртгэгдлээ)|"
    r"хэвлэгдлээ|тэглэгдлээ|шинэчлэгдлээ|хичээлдээ\s*(?:ирлээ|орлоо)|"
    r"амжилттай\s*(?:орлоо|бүртгэгдлээ|төлөгдлөө|хийгдлээ|солигдлоо|шилжлээ|шинэчлэгдлээ)|"
    r"hend\s*ch\s*buu|busdad\s*buu|huvaaltsaj\s*bolohgui|damjuulj\s*bolohgui|heleh\s*horiotoi|"
    r"buu\s*(?:hel|damjuul|zadruul|ug)|ajiltan\s*(?:hezee\s*ch\s*)?(?:kod|code)\s*asuudaggui|"
    r"zuvshuuruugui\s*bol|ta\s*bish\s*bol|zarlaga\s*garlaa|orlogo\s*orloo|hasagdlaa|tseneglegdlee|teglegdle|hevlegdlee|shinechlegdlee|"
    r"amjilttai\s*(?:orloo|burtgegdlee|tulugdl[ou]o|hiigdlee|soligdloo)|"
    r"never\s*share|do\s*not\s*share|don'?t\s*share|did\s*not\s*(?:make|authorize))"
)

OTP_DEMAND_RE = re.compile(
    r"(?i)(?:(?:илгээ(?!лээ\b)|явуул|буцааж|хариу|бичиж\s*(?:илгээ|явуул)|yvuul|ilgee|hariu|send\s*back|reply)"
    r"[^\n]{0,30}(?:\[OTP\]|код|оронтой|otp|pin|cvv|kod|password|нууц\s*үг)"
    r"|(?:\[OTP\]|код|оронтой|otp|pin|cvv|kod|nuuts\s*ug)[^\n]{0,30}"
    r"(?:илгээ(?!лээ\b)|явуул|буцааж|хариу|бичиж\s*(?:илгээ|явуул)|цуцал|yvuul|ilgee|hariu|tsutsal|send\s*back|reply))"
)

NEGATED_CODE_ACTION_RE = re.compile(
    r"(?i)(?:бүү|битгий|хэзээ\s*ч|асуудаггүй|buu|bitgii|asuudaggui|never|not)\s*"
    r"(?:хэл|илгээ|явуул|дамжуул|задруул|өг|hel|ilgee|yvuul|damjuul|ug|share|send)"
    r"|(?:дамжуулж|хуваалцаж|хэлж|задруулж|илгээж|damjuulj|huvaaltsaj|helj)\s*(?:болохгүй|хориотой|bolohgui|horiotoi)"
)

URGENT_THREAT_RE = re.compile(
    r"(?i)(?:яаралтай|түгжигд|хаагда|тасална|таслах|баривчил|битүүмжл|хугацаа\s*(?:дуус|үлд)|"
    r"цуцлагда|сүрдүүл|саатлаа|торгууль|"
    r"yaraltai|tugjigd|haagd|tasalna|taslah|bari[vw]chil|bituumj|tsutslagd|saatlaa|torguuli|"
    r"urgent|immediately|suspended|blocked|freeze|arrest|overdue|expired|24\s*hours?)"
)

PROMO_PCT_RE = re.compile(
    r"(?i)(?:\b\d{1,2}\s*%|1\+1|хямдар|хөнгөлөлт|худалдаанд|урамшуулал|"
    r"элсэлт\s*(?:авч|эхэллээ)|курсийн|бэлгэнд\s*олгоно|"
    r"hyamdar|hyamdral|hungulult|hudaldaand|uramshuulal|elselt\s*avch|discount|off\b|voucher|sale\b)"
)

CONCEPT_SEEDS_EN: Dict[str, Set[str]] = {
    "concept:urgent": {
        "urgent", "immediately", "today", "now", "hours", "suspended", "blocked",
        "locked", "expired", "freeze", "overdue", "warning", "alert", "limit",
    },
    "concept:prize_win": {
        "won", "winner", "prize", "claim", "reward", "award", "lottery", "congratulations",
        "selected", "cash", "bonus", "draw",
    },
    "concept:verify_account": {
        "verify", "confirm", "update", "validate", "reactivate", "login", "click",
        "link", "restore", "security", "unauthorized",
    },
    "concept:code_pin": {
        "otp", "pin", "cvv", "passcode", "password", "code", "verification",
    },
    "concept:bank_card": {
        "bank", "card", "account", "iban", "visa", "mastercard", "credit", "debit",
    },
    "concept:transfer_pay": {
        "transfer", "send", "pay", "payment", "deposit", "fee", "tax", "fine", "charge",
    },
    "concept:discount_offer": {
        "free", "sale", "discount", "offer", "promo", "special", "weekend", "shop", "save",
    },
    "concept:delivery_parcel": {
        "parcel", "package", "delivery", "courier", "customs", "post", "shipping", "track",
    },
    "concept:protective_warning": {
        "never", "share", "anyone", "nobody", "employee", "successfully", "completed", "official",
    },
}

CONCEPT_SEEDS_MN: Dict[str, Set[str]] = {
    "concept:urgent": {
        "яаралтай", "өнөөдөр", "хаагдах", "хаагдлаа", "түгжигдлээ", "түгжигдсэн", "хугацаа",
        "цуцлагдах", "баривчилна", "тасална", "битүүмжлэх", "сэжигтэй", "анхааруулга",
        "yaraltai", "unuudur", "haagdlaa", "haagd", "tugjigdlee", "hugatsaa", "tasalna",
        "bariwchilna", "barivchilna", "bituumjleh", "sejigtei", "anhaaruulga", "tsutslagdah",
    },
    "concept:prize_win": {
        "азтан", "хожлоо", "шагнал", "сугалаа", "ваучер", "бонус", "бэлэг",
        "aztan", "hojloo", "shagnal", "sugalaa", "vaucher", "bonus", "beleg",
    },
    "concept:verify_account": {
        "баталгаажуул", "баталгаажуулна", "шинэчил", "шинэчилнэ", "нэвтэр", "бүртгүүл",
        "идэвхжүүл", "сэргээх", "дарна", "холбоос", "холбо",
        "batalgaajuul", "shinechil", "nevter", "burtguul", "idevhjuul", "sergeeh", "holboos",
    },
    "concept:code_pin": {
        "код", "кодоо", "кодыг", "нууц", "пин", "нэг", "удаагийн", "оронтой",
        "kod", "kodoo", "nuuts", "pin", "cvv", "otp", "orontoi",
    },
    "concept:bank_card": {
        "банк", "карт", "картаа", "картын", "данс", "дансанд", "дансаар", "дансны",
        "хаан", "голомт", "төрийн", "ххб", "socialpay", "monpay",
        "bank", "kart", "kartaa", "dans", "dansand", "dansaar", "khanbank", "golomt",
    },
    "concept:transfer_pay": {
        "шилжүүл", "шилжүүлнэ", "төл", "төлнө", "төлбөр", "тушаа", "хураамж", "татвар",
        "торгууль", "шимтгэл", "урьдчилгаа", "зээл",
        "shiljuul", "tul", "tulnu", "tulbur", "tushaa", "huraamj", "tatvar", "torguuli", "shimtgel",
    },
    "concept:discount_offer": {
        "үнэгүй", "хямдарлаа", "хямдралтай", "хөнгөлөлт", "худалдаанд", "урамшуулал",
        "unegui", "hyamdarlaa", "hyamdral", "hungulult", "uramshuulal",
    },
    "concept:delivery_parcel": {
        "илгээмж", "ачаа", "хүргэлт", "шуудан", "гааль", "карго", "саатлаа",
        "ilgeemj", "achaa", "hurgelt", "shuudan", "gaali", "kargo", "saatsan", "saatlaa",
    },
    "concept:protective_warning": {
        "хэнд", "бүү", "битгий", "задруул", "дамжуул", "асуудаггүй", "амжилттай", "албан", "ёсны",
        "hend", "buu", "zadruul", "damjuul", "asuudaggui", "amjilttai", "alban", "yosnii",
    },
}


def lat2cyr_approx(token: str) -> str:
    """Монгол латин галиг үгийг ойролцоо Кирилл дуудлага руу буулгана (Cross-Script бууруулга)."""
    s = token.lower()
    if len(s) < 3 or s.startswith("[") or not re.fullmatch(r"[a-z]+", s):
        return ""
    repls = [
        ("sh", "ш"), ("ch", "ч"), ("ts", "ц"), ("kh", "х"), ("zh", "ж"),
        ("ya", "я"), ("yo", "ё"), ("yu", "ю"), ("ye", "е"),
        ("uu", "үү"), ("oo", "өө"), ("aa", "аа"), ("ee", "ээ"), ("ii", "ий"),
        ("ai", "ай"), ("ei", "эй"), ("oi", "ой"), ("ui", "үй"),
    ]
    for src, dst in repls:
        s = s.replace(src, dst)
    single = {
        "a": "а", "b": "б", "c": "ц", "d": "д", "e": "э", "f": "ф", "g": "г",
        "h": "х", "i": "и", "j": "ж", "k": "к", "l": "л", "m": "м", "n": "н",
        "o": "о", "p": "п", "q": "к", "r": "р", "s": "с", "t": "т", "u": "у",
        "v": "ү", "w": "в", "x": "х", "y": "й", "z": "з",
    }
    return "".join(single.get(ch, ch) for ch in s)


class CrossLingualBridge:
    """Англи ↔ Монгол (Кирилл + Латин) хоёр хэлний PMI концепц гүүр болон домэйн-тогтвортой шинжүүд."""

    def __init__(self, mn_to_concepts: Optional[Dict[str, List[str]]] = None):
        self.mn_to_concepts: Dict[str, List[str]] = mn_to_concepts or {}
        if not self.mn_to_concepts:
            for concept, words in CONCEPT_SEEDS_MN.items():
                for w in words:
                    self.mn_to_concepts.setdefault(w, []).append(concept)
        self.en_to_concepts: Dict[str, List[str]] = {}
        for concept, seeds in CONCEPT_SEEDS_EN.items():
            for s in seeds:
                self.en_to_concepts.setdefault(s, []).append(concept)
        self.stem4_to_concept: Dict[str, str] = {}
        for mn_seed, concepts in self.mn_to_concepts.items():
            if len(mn_seed) >= 5 and concepts and mn_seed[:4] not in self.stem4_to_concept:
                self.stem4_to_concept[mn_seed[:4]] = concepts[0]

    @classmethod
    def learn_from_mongguard(
        cls,
        mongguard_clean_csv: Path,
        top_k_per_concept: int = 28,
        min_df: int = 3,
    ) -> "CrossLingualBridge":
        """
        Зөвхөн гадаад сургалтын орчуулгын эх `mongguard_mn_clean.csv` дээрх
        зэрэгцээ (text_en, masked_mn) хосуудаас PMI тооцож EN->MN концепц гүүр сурна.
        (mn_val / mn_test_locked руу огт хандахгүй!)
        """
        mn_df: Counter = Counter()
        concept_counts: Counter = Counter()
        cooc: Dict[str, Counter] = defaultdict(Counter)
        n_rows = 0

        if mongguard_clean_csv.exists():
            with open(mongguard_clean_csv, encoding="utf-8", errors="replace", newline="") as f:
                for row in csv.DictReader(f):
                    n_rows += 1
                    en_toks = set(TOKEN_RE.findall((row.get("text_en") or "").lower()))
                    mn_toks = {
                        t for t in TOKEN_RE.findall((row.get("masked_mn") or "").lower())
                        if len(t) >= 3 and not t.startswith("[") and re.search(r"[а-яөүё]", t)
                    }
                    active_concepts = set()
                    for concept, seeds in CONCEPT_SEEDS_EN.items():
                        if en_toks & seeds:
                            active_concepts.add(concept)
                    for t in mn_toks:
                        mn_df[t] += 1
                    for c in active_concepts:
                        concept_counts[c] += 1
                        for t in mn_toks:
                            cooc[c][t] += 1

        mapping: Dict[str, Set[str]] = defaultdict(set)
        for concept, words in CONCEPT_SEEDS_MN.items():
            for w in words:
                mapping[w].add(concept)

        if n_rows > 0:
            for concept, c_cnt in concept_counts.items():
                if c_cnt < 3:
                    continue
                scored: List[Tuple[float, str]] = []
                for tok, co in cooc[concept].items():
                    if co < min_df or mn_df[tok] < min_df:
                        continue
                    pmi = math.log((co * n_rows) / (c_cnt * mn_df[tok]) + 1e-9)
                    if pmi > 0.85:
                        scored.append((pmi * math.log1p(co), tok))
                scored.sort(reverse=True)
                for _, tok in scored[:top_k_per_concept]:
                    mapping[tok].add(concept)

        return cls({k: sorted(v) for k, v in mapping.items()})

    def to_dict(self) -> Dict:
        return {"mn_to_concepts": self.mn_to_concepts}

    @classmethod
    def from_dict(cls, data: Dict) -> "CrossLingualBridge":
        return cls(data.get("mn_to_concepts") or {})

    def extract_tokens(
        self,
        raw_text: str,
        ext: Optional[EntityExtraction] = None,
        use_lat2cyr: bool = True,
        include_concepts: bool = True,
        include_structural: bool = True,
    ) -> List[str]:
        if ext is None:
            ext = normalize_and_extract(raw_text)

        tokens: List[str] = []
        masked_lower = ext.masked_text.lower()
        norm_lower = ext.normalized_text.lower()
        word_toks = TOKEN_RE.findall(masked_lower)

        # 1) EN & MN концепц гүүр (Stage 1 Zero-Shot ба Stage 2/3-д ашиглана)
        if include_concepts:
            en_map = self.en_to_concepts
            mn_map = self.mn_to_concepts
            stem4_map = self.stem4_to_concept
            for w in word_toks:
                if w in en_map:
                    tokens.extend(en_map[w])
                if w in mn_map:
                    tokens.extend(mn_map[w])
                elif not w.startswith("[") and len(w) >= 5:
                    c4 = stem4_map.get(w[:4])
                    if c4:
                        tokens.append(c4)

        # 2) Монгол Латин галигийг Кирилл + stem рүү буулгах (Stage 3-т идэвхтэй)
        if use_lat2cyr:
            for w in word_toks:
                if w.startswith("["):
                    continue
                if re.search(r"[а-яөүё]", w):
                    if len(w) >= 5:
                        tokens.append(f"stem:{w[:4]}")
                elif re.fullmatch(r"[a-z]{3,}", w):
                    l2c = lat2cyr_approx(w)
                    if l2c:
                        tokens.append(f"l2c:{l2c}")
                        if len(l2c) >= 4:
                            tokens.append(f"stem:{l2c[:4]}")
                        if include_concepts:
                            for c in self.mn_to_concepts.get(l2c, ()):
                                tokens.append(c)

        # 3) Бүтцийн тогтвортой шинжүүд (Домэйн хоорондын дохиолол)
        if include_structural:
            if ext.urls:
                tokens.append("struct:has_url")
                if any(SUSPICIOUS_URL_RE.search(u) for u in ext.urls):
                    tokens.append("struct:suspicious_tld")
                if any(OFFICIAL_URL_RE.search(u) for u in ext.urls):
                    tokens.append("struct:official_domain")
            if ext.ibans:
                if any(ext.valid_iban_flags.values()):
                    tokens.append("struct:has_valid_iban")
                if not all(ext.valid_iban_flags.values()):
                    tokens.append("struct:has_invalid_iban")
            if ext.accounts or ext.ibans:
                tokens.append("struct:has_account")
            if ext.phones:
                tokens.append("struct:has_phone")
                if any(HOTLINE_RE.fullmatch(p) for p in ext.phones):
                    tokens.append("struct:has_hotline")
            if ext.otps:
                tokens.append("struct:has_otp")
            if ext.amounts:
                tokens.append("struct:has_amount")
            if ext.mixed_script_repaired:
                tokens.append("struct:mixed_script")
            if ext.homoglyph_digits_repaired:
                tokens.append("struct:homoglyph_digits")
            if ext.has_prompt_injection_pattern:
                tokens.append("struct:prompt_injection")

            is_protective = bool(PROTECTIVE_RE.search(norm_lower))
            if is_protective:
                tokens.append("struct:protective_phrase")
            if OTP_DEMAND_RE.search(masked_lower) and not NEGATED_CODE_ACTION_RE.search(norm_lower):
                tokens.append("struct:otp_send_demand")
            if URGENT_THREAT_RE.search(norm_lower) and not is_protective:
                tokens.append("struct:urgent_threat")
            if PROMO_PCT_RE.search(norm_lower):
                tokens.append("struct:promo_pct")

        return tokens
