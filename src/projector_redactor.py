from __future__ import annotations

import html
import re
import unicodedata
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from src.cross_lingual_bridge import NEGATED_CODE_ACTION_RE, OTP_DEMAND_RE, SUSPICIOUS_URL_RE
from src.normalizer import (
    ACCOUNT_RE,
    AMOUNT_RE,
    CARD_RE,
    CVV_RE,
    DATE_SPAN_RE,
    EMAIL_RE,
    HOMOGLYPH_SPAN_RE,
    IBAN_HOMOGLYPH_RE,
    IBAN_RE,
    PHONE_INTL_RE,
    PHONE_MN_INTL_RE,
    PHONE_MN_RE,
    REGISTER_MN_RE,
    URL_RE,
    ZERO_WIDTH_RE,
    check_iban_mod97,
    extract_domestic_from_mn_iban,
    normalize_and_extract,
)
from src.registry_checker import (
    HOTLINE_RE,
    PROTECTIVE_NOTICE_RE,
    TRANSFER_DEMAND_RE,
    RegistryChecker,
    _extract_host,
    _host_matches,
)
from src.schema import EntityExtraction, RegistryVerdict

# Үйлчилгээний 3 латин үсэгтэй стандарт угтварыг ялгах боловч
# албан ёсны 3 үсэгтэй байгууллагын нэр/товчлолыг (NUM, UFE, TDB, OTP, MON, ARD, TAX...) андуурч тайрахгүй
_NON_PREFIX_TOKENS = {"NUM", "UFE", "TDB", "OTP", "PIN", "URL", "SMS", "CVV", "MON", "ARD", "BOG", "XAC", "CAP", "KHN", "GLM", "TAX"}

FAMILY_INTERMEDIARY_RE = re.compile(
    r"(?i)(?:\b(?:ээж(?:\s*ээ)?|аав(?:\s*аа)?|эгч(?:\s*ээ)?|ах(?:\s*аа)?|эмээ|өвөө|аниа|дүү)\b|"
    r"\bминий\s+(?:сургалт|төлбөр|шутис|муис|сэзис|данс|хаан|голомт|ххб|төрийн)|"
    r"\b(?:eej(?:ee)?|aav(?:\s*aa)?|egch(?:ee)?|ah(?:\s*aa)?)\b|"
    r"\bminii\s+(?:surgalt|tulbur|shutis|muis|sezis|ufe|must|dans|khan|golomt))"
)
INSTITUTIONAL_HEADER_RE = re.compile(
    r"(?i)(?:(?:сургалтын|санхүүгийн|төлбөрийн)\s*алба|захиргаа|мэдэгдэж\s*байна|"
    r"таны\s*(?:сургалтын\s*)?төлбөр|эрхэм\s*(?:оюутан|харилцагч)|"
    r"surgaltiin\s*alba|sanhuugiin\s*alba|tanii\s*(?:surgaltiin\s*)?tulbur)"
)


def strip_service_prefix(raw_text: str, configured_prefix: str = "") -> Tuple[str, str]:
    """
    Verify.MN Rule угтварыг ('ZAH:', 'SFS:' г.м.) шинжилгээний текстээс салгана.
    Буцаах утга: (илэрсэн_угтвар, цэвэр_үндсэн_текст).
    """
    raw = (raw_text or "").strip()
    if not raw:
        return "", ""

    pref = (configured_prefix or "").strip().rstrip(":").upper()
    if pref:
        m = re.match(rf"(?i)^\s*({re.escape(pref)})\s*:\s*", raw)
        if m:
            body = raw[m.end():].strip()
            return f"{m.group(1).upper()}:", body
        m2 = re.match(rf"(?i)^\s*({re.escape(pref)})(?:\s*-\s*|\s+)(?=\S)", raw)
        if m2:
            body = raw[m2.end():].strip()
            return f"{m2.group(1).upper()}", body
        return "", raw

    m_std = re.match(r"^\s*([A-Za-z]{3})\s*:\s*", raw)
    if m_std:
        tok = m_std.group(1).upper()
        if tok not in _NON_PREFIX_TOKENS:
            body = raw[m_std.end():].strip()
            return f"{tok}:", body
    return "", raw


def mask_tail4(raw_val: str) -> str:
    """Бүтэн утгын зөвхөн сүүлийн 4 тэмдэгтийг үлдээж проектор дээр далдална."""
    txt = (raw_val or "").strip().upper()
    for a, b in (("О", "0"), ("З", "3"), ("І", "1"), ("O", "0"), ("I", "1"), ("L", "1")):
        txt = txt.replace(a, b)
    compact = re.sub(r"[^A-Z0-9]", "", txt)
    if len(compact) >= 6:
        return f"•••• {compact[-4:]}"
    if len(compact) >= 4:
        return f"•••• {compact[-4:]}"
    return "••••"


def mask_sender_for_projector(sender: str) -> str:
    """Хувийн утасны дугаарыг далдалж, албан ёсны үсгэн Sender ID-г хэвээр харуулна."""
    s = (sender or "").strip()
    if not s:
        return "Тодорхойгүй"
    digits = re.sub(r"\D", "", s)
    if len(digits) >= 6:
        if s.startswith("+976") or (len(digits) == 11 and digits.startswith("976")):
            return f"+976 •••• {digits[-4:]}"
        return f"•••• {digits[-4:]}"
    return s


def _sanitize_url_pii(raw_url: str, strict_llm: bool = False) -> str:
    """URL-ийн домэйнийг хадгалж, query/fragment болон зам доторх урт тоон PII-г далдална."""
    has_scheme = bool(re.match(r"(?i)^https?://", raw_url))
    parse_in = raw_url if has_scheme else f"http://{raw_url}"
    try:
        sp = urlsplit(parse_in)
    except ValueError:
        return "[URL]" if strict_llm else "••••"

    path = re.sub(r"\d{6,}", "[ID]" if strict_llm else "••••", sp.path or "")
    query = "[REDACTED]" if sp.query else ""
    fragment = ""
    rebuilt = urlunsplit((sp.scheme if has_scheme else "", sp.netloc, path, query, fragment))
    if not has_scheme and rebuilt.startswith("//"):
        rebuilt = rebuilt[2:]
    return rebuilt


def _mask_homoglyph_account_match(match: re.Match, full_placeholder: Optional[str] = None) -> str:
    raw = match.group(0)
    if DATE_SPAN_RE.fullmatch(raw.strip()):
        return raw
    digits_count = len(re.findall(r"[0-9]", raw))
    letters_count = len(re.findall(r"[ОоЗзІіOoIl]", raw))
    if digits_count < 3 or letters_count > digits_count + 2:
        return raw

    def _map_chars(s: str) -> str:
        return (
            s.replace("О", "0").replace("о", "0")
            .replace("З", "3").replace("з", "3")
            .replace("І", "1").replace("і", "1")
            .replace("O", "0").replace("o", "0")
            .replace("I", "1").replace("l", "1")
        )

    def _fmt(val: str) -> str:
        return full_placeholder if full_placeholder is not None else mask_tail4(val)

    if re.search(r"\s", raw):
        ws_parts = raw.split()
        if len(ws_parts) >= 2:
            first_clean = re.sub(r"[.\-]+", "", _map_chars(ws_parts[0]))
            last_clean = re.sub(r"[.\-]+", "", _map_chars(ws_parts[-1]))
            if re.fullmatch(r"\d{9,12}", first_clean):
                return _fmt(first_clean) + " " + " ".join(ws_parts[1:])
            if re.fullmatch(r"\d{9,12}", last_clean):
                return " ".join(ws_parts[:-1]) + " " + _fmt(last_clean)
            if len(ws_parts) == 2 and len(first_clean) >= 5 and len(last_clean) >= 5:
                return raw

    compact = re.sub(r"[\s.\-]+", "", _map_chars(raw))
    if HOTLINE_RE.fullmatch(compact):
        return raw
    if re.fullmatch(r"\d{8,14}", compact):
        return _fmt(compact)
    return raw


def _redact_core(clean_text: str, ext: Optional[EntityExtraction], strict_llm: bool) -> str:
    text = clean_text or ""
    if not text:
        return ""
    # Zero-width болон fullwidth тэмдэгтээр PII масклалт алгасах эрсдэлээс хамгаалж эхлээд NFKC цэвэрлэнэ
    text = ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", html.unescape(text)))
    if ext is None:
        ext = normalize_and_extract(text)

    stashed: Dict[str, str] = {}
    counter = 0

    def _stash_literal(val: str) -> str:
        nonlocal counter
        key = f"\x00KEEP{counter}\x00"
        counter += 1
        stashed[key] = val
        return key

    # 0) И-мэйлийг URL_RE-ээс өмнө масклана (жишээ нь user@example.mn-ийн домэйн URL гэж андуурагдахгүй)
    work = EMAIL_RE.sub("[EMAIL]" if strict_llm else "••••@••••", text)

    # Холбоос (query/тоон PII цэвэрлэсэн) болон мөнгөн дүнг (350,000₮ г.м.) хамгаална
    work = URL_RE.sub(lambda m: _stash_literal(_sanitize_url_pii(m.group(0), strict_llm=strict_llm)), work)
    work = AMOUNT_RE.sub(lambda m: _stash_literal(m.group(0)), work)

    # 1) 16 оронтой карт (PAN), Монгол регистрийн дугаар, CVV
    work = CARD_RE.sub(
        (lambda _m: "[CARD]") if strict_llm else (lambda m: f"•••• •••• •••• {re.sub(r'[^0-9]', '', m.group(0))[-4:]}"),
        work,
    )
    work = REGISTER_MN_RE.sub("[REG_ID]" if strict_llm else "•• ••••", work)
    work = CVV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{'[CVV]' if strict_llm else '•••'}", work)

    # 1) IBAN болон homoglyph IBAN
    work = IBAN_RE.sub((lambda _m: "[IBAN]") if strict_llm else (lambda m: mask_tail4(m.group(0))), work)
    work = IBAN_HOMOGLYPH_RE.sub((lambda _m: "[IBAN]") if strict_llm else (lambda m: mask_tail4(m.group(0))), work)

    # 2) +976 / 976 олон улсын Монгол дугаар (ACCOUNT_RE-ээс өмнө)
    def _mask_phone(match: re.Match) -> str:
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if HOTLINE_RE.fullmatch(digits):
            return raw
        if len(digits) == 11 and digits.startswith("976") and HOTLINE_RE.fullmatch(digits[3:]):
            return raw
        return "[PHONE]" if strict_llm else mask_tail4(raw)

    work = PHONE_MN_INTL_RE.sub(_mask_phone, work)

    # 3) Дотоод дансны дугаар (9-12 орон) ба homoglyph данс
    work = ACCOUNT_RE.sub((lambda _m: "[ACCOUNT]") if strict_llm else (lambda m: mask_tail4(m.group(0))), work)
    work = HOMOGLYPH_SPAN_RE.sub(
        lambda m: _mask_homoglyph_account_match(m, full_placeholder="[ACCOUNT]" if strict_llm else None),
        work,
    )

    # 4) Бусад утасны дугаар (1800/1900 албан лавлах дугаараас бусдыг далдална)
    work = PHONE_INTL_RE.sub(_mask_phone, work)
    work = PHONE_MN_RE.sub(_mask_phone, work)

    # 5) Нэг удаагийн нууц код (OTP) далдална
    otp_rep = "[OTP]" if strict_llm else "••••"
    for code in ext.otps:
        work = re.sub(
            rf"(?<![A-Za-zА-Яа-яӨҮөүЁё\d]){re.escape(code)}(?![A-Za-zА-Яа-яӨҮөүЁё\d])",
            otp_rep,
            work,
        )

    for key, orig in stashed.items():
        work = work.replace(key, orig)

    return re.sub(r"\s{2,}", " ", work).strip()


def redact_sms_for_projector(clean_text: str, ext: Optional[EntityExtraction] = None) -> str:
    """
    Проектор дээр хувийн утасны дугаар, банкны данс/IBAN, карт, и-мэйл, регистр, CVV болон OTP кодыг далдалж,
    шүүгчийн бичсэн бусад бүх үгийг (жишээ нь 'хөх дэвтэр', мөнгөн дүн, домэйн) хэвээр харуулна.
    """
    return _redact_core(clean_text, ext=ext, strict_llm=False)


def redact_sms_for_llm(clean_text: str, ext: Optional[EntityExtraction] = None) -> str:
    """
    Гадаад Tier-2 LLM рүү илгээхээс өмнө сүүлийн 4 орон ч үлдээлгүй бүх PII-г
    ([IBAN], [CARD], [ACCOUNT], [PHONE], [OTP], [EMAIL], [REG_ID], [CVV]) бүрэн далдална.
    """
    return _redact_core(clean_text, ext=ext, strict_llm=True)


def extract_rule_signals(clean_text: str, ext: EntityExtraction) -> List[Dict[str, str]]:
    """
    ML ангиллын гаднах дүрэм, нормализатор, MOD-97 шалгалтын шинжүүдийг
    жинхэнэ эх үүсвэртэй нь ялгаж буцаана.
    """
    signals: List[Dict[str, str]] = []
    norm = ext.normalized_text or clean_text or ""
    norm_lower = norm.lower()
    masked_lower = (ext.masked_text or "").lower()

    if TRANSFER_DEMAND_RE.search(norm):
        signals.append({"label": "Төлбөр шилжүүлэх хүсэлт", "source": "Дүрэм"})
    if OTP_DEMAND_RE.search(masked_lower) and not NEGATED_CODE_ACTION_RE.search(norm_lower):
        signals.append({"label": "Нууц код буцаан нэхсэн", "source": "Дүрэм"})
    if ext.urls and any(SUSPICIOUS_URL_RE.search(u) for u in ext.urls):
        signals.append({"label": "Сэжигтэй / богино домэйн", "source": "Дүрэм"})
    if PROTECTIVE_NOTICE_RE.search(norm) and not TRANSFER_DEMAND_RE.search(norm):
        signals.append({"label": "Хамгаалах санамж («бүү өгөөрэй» / баримт)", "source": "Дүрэм"})
    if ext.homoglyph_digits_repaired or ext.mixed_script_repaired:
        signals.append({"label": "Үсэг-тооны төөрөгдүүлэлт зассан", "source": "Нормализатор"})
    if ext.has_prompt_injection_pattern:
        signals.append({"label": "Заавар эвдэх оролдлого тусгаарласан", "source": "Нормализатор"})
    if any(not ok for ok in ext.valid_iban_flags.values()):
        signals.append({"label": "IBAN хяналтын орон буруу", "source": "MOD-97 шалгалт"})
    return signals


def _short_org_label(org: Dict[str, Any]) -> str:
    name = str(org.get("name") or org.get("id") or "Байгууллага")
    return name.split("(")[0].strip()


def _official_compare_value(org: Dict[str, Any]) -> str:
    accounts = [str(a) for a in org.get("accounts", []) if str(a).strip()]
    ibans = [str(ib) for ib in org.get("ibans", []) if str(ib).strip()]
    domains = [str(d) for d in org.get("official_domains", []) if str(d).strip()]
    if accounts:
        return mask_tail4(accounts[0])
    if ibans:
        return mask_tail4(ibans[0])
    if domains:
        return domains[0]
    return "Зөвхөн албан апп / QPay"


def build_registry_display(
    clean_text: str,
    ext: EntityExtraction,
    verdict: RegistryVerdict,
    checker: RegistryChecker,
) -> Dict[str, Any]:
    """
    Бүтэн утгаар тулгасан RegistryVerdict-ийг дэлгэц дээр харуулах
    4 төлөв ('Таарсан', 'Зөрсөн', 'Баталгаажуулах бүртгэл олдсонгүй', 'Тулгах зүйлгүй')
    болон далдлагдсан харьцуулалтын хос болгон хувиргана.
    """
    org_map = {str(o.get("id")): o for o in checker.list_orgs()}
    matched_org = org_map.get(verdict.matched_org_id or "")
    safe_reason = redact_sms_for_projector(verdict.reason_mn or "")

    # 1. ЗӨРСӨН
    if verdict.status == "MISMATCH_ALERT":
        org_short = _short_org_label(matched_org) if matched_org else (verdict.matched_org_name or "Байгууллага")
        reg_label = f"{org_short}-ийн бүртгэлд"
        official_domains = [str(d).lower() for d in (matched_org or {}).get("official_domains", [])]
        official_ibans = {str(ib).upper() for ib in (matched_org or {}).get("ibans", [])}
        official_accounts = {str(a) for a in (matched_org or {}).get("accounts", [])}
        for ib in official_ibans:
            dom = extract_domestic_from_mn_iban(ib)
            if dom:
                official_accounts.add(dom)

        bad_urls = [u for u in ext.urls if not _host_matches(_extract_host(u), official_domains)]
        invalid_ibans = [ib for ib, ok in ext.valid_iban_flags.items() if not ok]
        mismatched_ibans = [ib for ib in ext.ibans if ib.upper() not in official_ibans]
        mismatched_accs = [acc for acc in ext.accounts if acc not in official_accounts]
        non_hotline_phones = [p for p in ext.phones if not HOTLINE_RE.fullmatch(p)]

        if bad_urls:
            sms_val = _extract_host(bad_urls[0]) or bad_urls[0]
            reg_val = official_domains[0] if official_domains else _official_compare_value(matched_org or {})
        elif invalid_ibans:
            sms_val = f"{mask_tail4(invalid_ibans[0])} (MOD-97 алдаатай)"
            reg_val = _official_compare_value(matched_org or {})
        elif mismatched_ibans or mismatched_accs:
            bad = (mismatched_ibans + mismatched_accs)[0]
            sms_val = mask_tail4(bad)
            reg_val = _official_compare_value(matched_org or {})
        elif non_hotline_phones:
            sms_val = f"{mask_tail4(non_hotline_phones[0])} (утас/хэтэвч)"
            reg_val = _official_compare_value(matched_org or {})
        else:
            sms_val = mask_tail4((ext.ibans + ext.accounts + ext.phones)[0]) if (ext.ibans or ext.accounts or ext.phones) else "Зөрсөн мэдээлэл"
            reg_val = _official_compare_value(matched_org or {})

        is_family = (
            bool(FAMILY_INTERMEDIARY_RE.search(clean_text or ""))
            and not bool(INSTITUTIONAL_HEADER_RE.search(clean_text or ""))
            and not bool(ext.urls)
            and not ext.has_prompt_injection_pattern
        )
        policy_note = (
            "Гэр бүл, хувь хүний ярианд сургууль/байгууллагын төлбөр дурдаж өөр данс бичсэн тул утсаар ярьж нягтлахыг зөвлөнө."
            if is_family
            else "Дэлгэц дээр дансыг далдалсан бөгөөд бүтэн утгаар тулгаж зөрүүг тогтоов."
        )

        return {
            "ui_code": "MISMATCH",
            "verdict_mn": "Зөрсөн",
            "org_name": org_short,
            "sms_side_label": "Зурваст",
            "sms_side_value": sms_val,
            "reg_side_label": reg_label,
            "reg_side_value": reg_val,
            "reason_mn": safe_reason,
            "policy_note_mn": policy_note,
            "family_intermediary": is_family,
        }

    # 2. ТААРСАН (Зөвхөн бодит данс/IBAN эсвэл домэйн тулгалт хийсэн үед)
    if verdict.status == "MATCHED" and (ext.ibans or ext.accounts or ext.urls):
        org_short = _short_org_label(matched_org) if matched_org else (verdict.matched_org_name or "Байгууллага")
        reg_label = f"{org_short}-ийн бүртгэлд"
        if ext.ibans or ext.accounts:
            matched_item = (ext.ibans + ext.accounts)[0]
            sms_val = mask_tail4(matched_item)
            reg_val = sms_val
            policy_note = "Бүтэн дансны дугаар туршилтын бүртгэлтэй таарч байна."
        else:
            host = _extract_host(ext.urls[0]) or ext.urls[0]
            official_domains = [str(d).lower() for d in (matched_org or {}).get("official_domains", [])]
            sms_val = host
            reg_val = official_domains[0] if official_domains else host
            policy_note = "Домэйн таарсан нь тухайн зурвас бүхэлдээ аюулгүй гэсэн баталгаа болохгүй — агуулгыг давхар шалгана."
        return {
            "ui_code": "MATCHED",
            "verdict_mn": "Таарсан",
            "org_name": org_short,
            "sms_side_label": "Зурваст",
            "sms_side_value": sms_val,
            "reg_side_label": reg_label,
            "reg_side_value": reg_val,
            "reason_mn": safe_reason,
            "policy_note_mn": policy_note,
        }

    # 3. БАТАЛГААЖУУЛАХ БҮРТГЭЛ ОЛДСОНГҮЙ
    if verdict.status in ("UNREGISTERED_ORG_SHADOW", "OFFICIAL_CLAIM_NO_ORG_SHADOW") or (
        verdict.status == "PERSONAL_NO_ORG" and bool(ext.urls)
    ):
        if ext.urls:
            sms_val = _extract_host(ext.urls[0]) or ext.urls[0]
        elif verdict.matched_org_name:
            sms_val = verdict.matched_org_name.replace("(Бүртгэлд ороогүй)", "").strip()
        elif ext.ibans or ext.accounts:
            sms_val = mask_tail4((ext.ibans + ext.accounts)[0])
        else:
            sms_val = "Бүртгэлгүй нэр"
        return {
            "ui_code": "NOT_FOUND",
            "verdict_mn": "Баталгаажуулах бүртгэл олдсонгүй",
            "org_name": verdict.matched_org_name or "",
            "sms_side_label": "Зурваст",
            "sms_side_value": sms_val,
            "reg_side_label": "Туршилтын бүртгэлд",
            "reg_side_value": "Бүртгэл олдсонгүй",
            "reason_mn": safe_reason,
            "policy_note_mn": "Бүртгэлгүй байгууллага эсвэл холбоос гэдгээр нь шууд залилан гэж дүгнэхгүй — агуулгаар нь шалгана.",
        }

    # 4. ТУЛГАХ ЗҮЙЛГҮЙ
    if ext.ibans or ext.accounts:
        sms_val = f"{mask_tail4((ext.ibans + ext.accounts)[0])} (хувь хүн)"
    elif ext.otps:
        sms_val = "Данс, домэйнгүй (OTP санамж)"
    else:
        sms_val = "Данс, домэйн агуулаагүй"

    return {
        "ui_code": "NOTHING_TO_COMPARE",
        "verdict_mn": "Тулгах зүйлгүй",
        "org_name": _short_org_label(matched_org) if matched_org else "",
        "sms_side_label": "Зурваст",
        "sms_side_value": sms_val,
        "reg_side_label": "Бүртгэлийн тулгалт",
        "reg_side_value": "Тулгах зүйлгүй",
        "reason_mn": verdict.reason_mn,
        "policy_note_mn": "Байгууллагын данс/домэйн дурдаагүй тул бүртгэлээр буруутгахгүй.",
    }
