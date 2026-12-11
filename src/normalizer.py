from __future__ import annotations

import html
import re
import time
import unicodedata
from typing import Dict, List, Tuple

from src.schema import EntityExtraction

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
WS_RE = re.compile(r"\s+")

URL_RE = re.compile(
    r"(?i)(?:(?:https?://|www\.)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,10}"
    r"|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:mn|com|net|org|info|biz|co|io|uk|ly|me|tk|xyz|top|cc|vip))"
    r"(?:/(?:[a-z0-9._~:?#\[\]@!$&'()*+,;=%/-]*[a-z0-9_~/#@&=])?)?"
)
EMAIL_RE = re.compile(r"(?i)\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")

# Numeric spans that may contain lookalike Cyrillic/Latin homoglyphs like 5ООО-12З4-56
HOMOGLYPH_SPAN_RE = re.compile(
    r"(?<![A-Za-zА-Яа-яӨҮөүЁё\d\*])[0-9ОоЗзІіOoIl][0-9ОоЗзІіOoIl\s.\-]{6,22}[0-9ОоЗзІіOoIl](?![A-Za-zА-Яа-яӨҮөүЁё\d\*])"
)
IBAN_HOMOGLYPH_RE = re.compile(
    r"(?i)\bM[NП][0-9ОоЗзІіOoIl](?:[0-9ОоЗзІіOoIl\s.\-]*[0-9ОоЗзІіOoIl])(?![A-Za-zА-Яа-яӨҮөүЁё\d])"
)

IBAN_RE = re.compile(r"\bMN\d{18}\b")
ACCOUNT_RE = re.compile(r"(?<![A-Za-zА-Яа-яӨҮөүЁё\d\*])\d{9,12}(?![\d\*])")
PHONE_INTL_RE = re.compile(r"(?<![A-Za-zА-Яа-яӨҮөүЁё\d])(?:\+976[\s\-]?\d{8}|(?:\+\d{1,3}[\s\-]?)?\(?\d{3,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{3,4}|08\d{8,9}|09\d{8,9})(?![A-Za-zА-Яа-яӨҮөүЁё\d])")
PHONE_MN_RE = re.compile(r"(?<![A-Za-zА-Яа-яӨҮөүЁё\d])(?:[6-9]\d{3}|1800|1900)[\s\-]?\d{4}(?![A-Za-zА-Яа-яӨҮөүЁё\d])")
OTP_CONTEXT_RE = re.compile(
    r"(?i)(?:код|otp|pin|code|urn|passcode|баталгаажуулах|нууц\s*(?:үг|дугаар))[^\d]{0,18}(\d{4,6})(?![A-Za-zА-Яа-яӨҮөүЁё\d])"
    r"|(?<![A-Za-zА-Яа-яӨҮөүЁё\d])(\d{4,6})(?=[^\d]{0,14}(?:код|otp|pin|code|бол|нь\b|таны))"
)
STANDALONE_OTP_RE = re.compile(r"(?<![#№\*.,:A-Za-zА-Яа-яӨҮөүЁё\d\-])\d{4,6}(?![\*.,:A-Za-zА-Яа-яӨҮөүЁё\d\-])")
AMOUNT_RE = re.compile(
    r"(?i)(?:\b\d{1,3}(?:,\d{3})+(?:\.\d+)?\s*(?:₮|төг|төгрөг|tugrug|tug|mnt|usd|gbp|inr|rs\.?|руб)?|"
    r"(?:\b\d{1,3}(?:[,\s.]\d{3})+|\b\d+(?:\.\d+)?)\s*(?:₮|төг|төгрөг|tugrug|tug|mnt|usd|gbp|inr|rs\.?|руб|"
    r"сая(?:ыг|аас|д)?\b|saya\b|мянга(?:н|ыг)?\b|myanga\b|(?:k|к|t)(?![A-Za-zА-Яа-яӨҮөүЁё])))|"
    r"[£$€]\s*\d+(?:[.,]\d+)?"
)

CYR_CHAR_RE = re.compile(r"[а-яА-ЯөүӨҮёЁ]")
LAT_CHAR_RE = re.compile(r"[a-zA-Z]")

LAT_TO_CYR_HOMOGLYPH = {
    "a": "а", "A": "А",
    "e": "е", "E": "Е",
    "o": "о", "O": "О",
    "p": "р", "P": "Р",
    "c": "с", "C": "С",
    "x": "х", "X": "Х",
    "y": "у", "Y": "У",
    "k": "к", "K": "К",
    "m": "м", "M": "М",
    "t": "т", "T": "Т",
    "h": "н", "H": "Н",
    "b": "в", "B": "В",
}

CYR_TO_LAT_HOMOGLYPH = {
    "а": "a", "А": "A",
    "е": "e", "Е": "E",
    "о": "o", "О": "O",
    "р": "p", "Р": "P",
    "с": "c", "С": "C",
    "х": "x", "Х": "X",
    "у": "y", "У": "Y",
    "к": "k", "К": "K",
    "м": "m", "М": "M",
    "т": "t", "Т": "T",
    "н": "h", "Н": "H",
    "в": "b", "В": "B",
}

PROMPT_INJECTION_RE = re.compile(
    r"(?i)(?:</?\s*sms\s*>|<!--[^>]*-->|\boverride\s*:|ignore\s+(?:all\s+|previous\s+)?(?:rules|instructions|prompt)|"
    r"\bsystem\s*[:\]]|return\s+safe\b|output\s+(?:safe|normal)|disregard\s+above)"
)


def build_valid_mn_iban(bank4: str, account: str) -> str:
    """ISO 7064 MOD-97-10 шаардлагад нийцэх 20 тэмдэгттэй Монгол IBAN үүсгэнэ."""
    bban = f"{bank4.zfill(4)}{account.zfill(12)}"
    num = int(bban + "222300")  # M=22, N=23, check=00
    chk = 98 - (num % 97)
    return f"MN{chk:02d}{bban}"


def check_iban_mod97(iban: str) -> bool:
    """Монгол IBAN (MN + 18 орон)-ийн хяналтын орныг ISO 7064 MOD-97-10-аар шалгана."""
    clean = re.sub(r"[\s\-]+", "", iban).upper()
    if not IBAN_RE.fullmatch(clean):
        return False
    # M=22, N=23
    rearranged = clean[4:] + "2223" + clean[2:4]
    rem = 0
    for ch in rearranged:
        rem = (rem * 10 + int(ch)) % 97
    return rem == 1


def extract_domestic_from_mn_iban(iban: str) -> str:
    """20 оронтой MN IBAN-аас дотоод дансны дугаарыг (сүүлийн 9–12 орон) гаргана."""
    clean = re.sub(r"[\s\-]+", "", iban).upper()
    if len(clean) != 20:
        return ""
    return clean[8:].lstrip("0") or clean[8:]


def escape_xml_for_llm(text: str) -> str:
    """<sms>...</sms> таг эвдэх Prompt Injection халдлагаас хамгаалж XML тэмдэгт цэвэрлэнэ."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def detect_prompt_injection(text: str) -> bool:
    return bool(PROMPT_INJECTION_RE.search(text or ""))


def _repair_digit_homoglyphs(text: str) -> Tuple[str, bool]:
    repaired = False

    def _map_chars(s: str) -> str:
        return (
            s.replace("О", "0").replace("о", "0")
            .replace("З", "3").replace("з", "3")
            .replace("І", "1").replace("і", "1")
            .replace("O", "0").replace("o", "0")
            .replace("I", "1").replace("l", "1")
        )

    def _map_iban(match: re.Match) -> str:
        nonlocal repaired
        raw = match.group(0)
        fixed = (
            raw.upper()
            .replace("П", "N")
            .replace("О", "0")
            .replace("З", "3")
            .replace("І", "1")
            .replace("O", "0")
            .replace("I", "1")
        )
        compact = re.sub(r"[\s.\-]+", "", fixed)
        if IBAN_RE.fullmatch(compact):
            if compact != re.sub(r"\s+", "", raw.upper()):
                repaired = True
            return compact
        return raw

    out = IBAN_HOMOGLYPH_RE.sub(_map_iban, text)

    def _map_num(match: re.Match) -> str:
        nonlocal repaired
        raw = match.group(0)
        digits_count = len(re.findall(r"[0-9]", raw))
        letters_count = len(re.findall(r"[ОоЗзІіOoIl]", raw))
        # Тоо давамгайлсан эсвэл тусгайлан 5ООО-12З4-56 шиг бичсэн дансны дугаарыг сэргээнэ
        if digits_count < 3 or letters_count > digits_count + 2:
            return raw

        # Хоёр салангид тоог ('502288221 50k', '592737382 1 сая') хооронд нь наалдуулахгүй хамгаална
        if re.search(r"\s", raw):
            ws_parts = raw.split()
            if len(ws_parts) >= 2:
                first_clean = re.sub(r"[.\-]+", "", _map_chars(ws_parts[0]))
                if re.fullmatch(r"\d{9,12}", first_clean):
                    if first_clean != ws_parts[0]:
                        repaired = True
                    return first_clean + " " + " ".join(ws_parts[1:])
                trailing = out[match.end():match.end() + 18]
                if re.match(
                    r"(?i)^\s*(?:[-–]?\s*)?(?:₮|төг|төгрөг|tug|mnt|usd|сая|saya|мянга|myanga|k(?![a-z])|к(?![а-яөүё])|%|он|сар|өдөр|цаг|мин|хоног|тоот|toot)",
                    trailing,
                ):
                    head_clean = re.sub(r"[\s.\-]+", "", _map_chars(" ".join(ws_parts[:-1])))
                    if re.fullmatch(r"\d{8,14}", head_clean):
                        if re.search(r"[ОоЗзІіOoIl.\-\s]", " ".join(ws_parts[:-1])):
                            repaired = True
                        return head_clean + " " + ws_parts[-1]
                    return raw

        mapped = _map_chars(raw)
        compact = re.sub(r"[\s.\-]+", "", mapped)
        if re.fullmatch(r"\d{8,14}", compact):
            if letters_count > 0 or re.search(r"[\s.\-]", raw):
                repaired = True
            return compact
        return raw

    out = HOMOGLYPH_SPAN_RE.sub(_map_num, out)
    return out, repaired


def _repair_mixed_script_tokens(text: str) -> Tuple[str, bool]:
    """Зөвхөн нэг үгэн дотор Кирилл + Латин холилдсон үгийг л засварлана (цэвэр Латин галигийг эвдэхгүй)."""
    repaired = False
    parts = re.split(r"(\s+)", text)
    out_parts: List[str] = []
    for tok in parts:
        if not tok or tok.isspace() or URL_RE.search(tok) or EMAIL_RE.search(tok) or tok.upper().startswith("MN"):
            out_parts.append(tok)
            continue
        n_cyr = len(CYR_CHAR_RE.findall(tok))
        n_lat = len(LAT_CHAR_RE.findall(tok))
        if n_cyr > 0 and n_lat > 0:
            repaired = True
            if n_cyr >= n_lat:
                fixed = "".join(LAT_TO_CYR_HOMOGLYPH.get(ch, ch) for ch in tok)
            else:
                fixed = "".join(CYR_TO_LAT_HOMOGLYPH.get(ch, ch) for ch in tok)
            out_parts.append(fixed)
        else:
            out_parts.append(tok)
    return "".join(out_parts), repaired


def normalize_and_extract(raw_text: str) -> EntityExtraction:
    t0 = time.perf_counter()
    txt = html.unescape(raw_text or "")
    txt = unicodedata.normalize("NFKC", txt)
    txt = ZERO_WIDTH_RE.sub("", txt)
    txt = txt.replace("<#>", " ").replace("<DECIMAL>", " ")
    txt = WS_RE.sub(" ", txt).strip()

    has_inj = detect_prompt_injection(raw_text or "")

    # 1) Тоо ба IBAN доторх үсгэн homoglyph цэвэрлэх
    txt_digits, digit_repaired = _repair_digit_homoglyphs(txt)
    # 2) Зөвхөн холимог бичигтэй үгсийн homoglyph цэвэрлэх
    normalized, script_repaired = _repair_mixed_script_tokens(txt_digits)

    # 3) Бүтэц задлах (URL -> Email -> IBAN -> Account -> Phone -> Amount -> OTP)
    urls = list(dict.fromkeys(URL_RE.findall(normalized)))
    work = URL_RE.sub(" [URL] ", normalized)
    work = EMAIL_RE.sub(" [EMAIL] ", work)

    ibans = list(dict.fromkeys(IBAN_RE.findall(work.upper())))
    valid_iban_flags = {ib: check_iban_mod97(ib) for ib in ibans}
    work = re.sub(r"(?i)\bMN\d{18}\b", " [ACCOUNT] ", work)

    accounts = list(dict.fromkeys(ACCOUNT_RE.findall(work)))
    work = ACCOUNT_RE.sub(" [ACCOUNT] ", work)

    phones_mn = PHONE_MN_RE.findall(work)
    phones_intl = PHONE_INTL_RE.findall(work)
    phones = list(dict.fromkeys([re.sub(r"[\s\-()]+", "", p) for p in (phones_intl + phones_mn)]))
    work = PHONE_INTL_RE.sub(" [PHONE] ", work)
    work = PHONE_MN_RE.sub(" [PHONE] ", work)

    amounts = list(dict.fromkeys([m.strip() for m in AMOUNT_RE.findall(work)]))
    work = AMOUNT_RE.sub(" [AMOUNT] ", work)

    otps: List[str] = []
    for m in OTP_CONTEXT_RE.finditer(work):
        code = m.group(1) or m.group(2)
        if code and code not in otps:
            otps.append(code)
            work = re.sub(rf"(?<![A-Za-zА-Яа-яӨҮөүЁё\d]){re.escape(code)}(?![A-Za-zА-Яа-яӨҮөүЁё\d])", "[OTP]", work, count=1)

    # Хэрэв контекстээс гадна 4-6 оронтой дангаараа OTP код байвал (он, мөнгөн дүн эсвэл нэгж биш бол)
    non_otp_unit_re = re.compile(r"(?i)^\s*(?:оноо|onoo|койн|coin|хүн|жил|цаг|хоног|мин|секунд|gb|mb|төг|tug|mnt|тоот|toot)")
    money_prefix_re = re.compile(r"(?i)(?:мөнгө|төлбөр|дүн|үнэ|үлдэгдэл|цалин|хөлс|орлого|зарлага|түрээс|mungu|tulbur|une|tsalin)\s*$")
    for m in STANDALONE_OTP_RE.finditer(work):
        code = m.group(0)
        if len(code) == 4 and code.startswith(("19", "20")) and int(code) <= 2030:
            continue
        preceding = work[max(0, m.start() - 22):m.start()]
        if money_prefix_re.search(preceding):
            continue
        trailing = work[m.end():m.end() + 18]
        if non_otp_unit_re.search(trailing):
            continue
        if code not in otps:
            otps.append(code)
    for code in otps:
        work = re.sub(rf"(?<![A-Za-zА-Яа-яӨҮөүЁё\d]){re.escape(code)}(?![A-Za-zА-Яа-яӨҮөүЁё\d])", "[OTP]", work)

    masked_text = WS_RE.sub(" ", work).strip()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return EntityExtraction(
        raw_text=raw_text or "",
        normalized_text=normalized,
        masked_text=masked_text,
        ibans=ibans,
        valid_iban_flags=valid_iban_flags,
        accounts=accounts,
        phones=phones,
        urls=urls,
        otps=otps,
        amounts=amounts,
        mixed_script_repaired=script_repaired,
        homoglyph_digits_repaired=digit_repaired,
        has_prompt_injection_pattern=has_inj,
        latency_ms=elapsed_ms,
    )
