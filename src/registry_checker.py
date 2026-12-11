from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from src.normalizer import (
    check_iban_mod97,
    extract_domestic_from_mn_iban,
    normalize_and_extract,
)
from src.schema import EntityExtraction, RegistryVerdict

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REGISTRY_PATH = PROJECT_ROOT / "data" / "watchlist_registry.json"

UNREGISTERED_ORG_KEYWORDS = [
    ("сөх", "СӨХ (Бүртгэлд ороогүй)"),
    ("suh", "СӨХ (Бүртгэлд ороогүй)"),
    ("гааль", "Гаалийн газар (Бүртгэлд ороогүй)"),
    ("gaali", "Гаалийн газар (Бүртгэлд ороогүй)"),
    ("цагдаа", "Цагдаагийн газар (Бүртгэлд ороогүй)"),
    ("tsagdaa", "Цагдаагийн газар (Бүртгэлд ороогүй)"),
    ("татварын", "Татварын газар (Бүртгэлд ороогүй)"),
    ("tatvariin", "Татварын газар (Бүртгэлд ороогүй)"),
    ("шшгг", "ШШГГ (Бүртгэлд ороогүй)"),
    ("шүүхийн шийдвэр", "ШШГГ (Бүртгэлд ороогүй)"),
    ("ндш", "НДШ / Нийгмийн даатгал (Бүртгэлд ороогүй)"),
    ("ард койн", "Ард Койн (Бүртгэлд ороогүй)"),
    ("ardcoin", "Ард Койн (Бүртгэлд ороогүй)"),
    ("арилжааны банкны холбоо", "Арилжааны банкны холбоо (Бүртгэлд ороогүй)"),
    ("карго", "Карго (Бүртгэлд ороогүй)"),
    ("kargo", "Карго (Бүртгэлд ороогүй)"),
]

UNREGISTERED_BANK_KEYWORDS = [
    ("хас банк", "Хас Банк (Бүртгэлд ороогүй)"),
    ("хас", "Хас Банк (Бүртгэлд ороогүй)"),
    ("xacbank", "Хас Банк (Бүртгэлд ороогүй)"),
    ("капитрон", "Капитрон Банк (Бүртгэлд ороогүй)"),
    ("capitron", "Капитрон Банк (Бүртгэлд ороогүй)"),
    ("богд банк", "Богд Банк (Бүртгэлд ороогүй)"),
    ("bogd bank", "Богд Банк (Бүртгэлд ороогүй)"),
    ("м банк", "М Банк (Бүртгэлд ороогүй)"),
    ("m bank", "М Банк (Бүртгэлд ороогүй)"),
    ("ариг банк", "Ариг Банк (Бүртгэлд ороогүй)"),
    ("arig bank", "Ариг Банк (Бүртгэлд ороогүй)"),
    ("тээвэр хөгжлийн", "Тээвэр Хөгжлийн Банк (Бүртгэлд ороогүй)"),
    ("transbank", "Тээвэр Хөгжлийн Банк (Бүртгэлд ороогүй)"),
]

# Хувь хүн өөрийн дансны банкийг ('khanbank 50k 500228282') бичих ба банк өөрөө мөнгө/код нэхсэн дүр эсгэлийг ялгана
BANK_IMPERSONATION_PRETEXT_RE = re.compile(
    r"(?i)(?:таны\s*(?:данс|карт|интернет\s*банк|апп|эрх|гүйлгээ|мэдээлэл|нэр\s*дээр|зээл)|"
    r"түгжигд|хаагд|блоклогд|хязгаарлагд|цуцлагд|сэжигтэй\s*гүйлгээ|"
    r"хамгаалалтын\s*данс|аюулгүй\s*данс|данс\s*хамгаал|(?:шинэ|тусгай)\s*дансанд\s*(?:байршуул|шилжүүл)|"
    r"мөнгөө\s*(?:түр\s*)?байршуул|тасална|баривчил|битүүмжл|"
    r"зээл(?:ийн)?\s*(?:хүсэлт|эрх|шимтгэл|батлагд|судалгаа|цуцл|гарах)|"
    r"урьдчилгаа\s*шимтгэл|хураамж|торгууль|шимтгэл|хожлоо|азтан|сугалаа|буцаан\s*олголт|урамшууллын\s*эрх|"
    r"банкнаас|банкны\s*(?:алба|холбоо|ажилтан)|эрхэм\s*харилцагч|"
    r"нууц\s*(?:үг|код|дугаар)|пин\s*код|\botp\b|\bcvv\b|баталгаажуул|шинэчил|яаралтай|"
    r"tanii\s*(?:dans|kart|zeel|guilgee|erh|ner\s*deer)|"
    r"tugjigd|haagd|blocklogd|hamgaalaltiin\s*dans|dans\s*hamgaal|zeel(?:iin)?|uridchilgaa|shimtgel|"
    r"huraamj|torguuli|hojloo|aztan|nuuts\s*(?:ug|kod)|pin\s*kod|batalgaajuul|shinechil|yaraltai|"
    r"banknaas|banknii\s*(?:holboo|ajiltan))"
)

OFFICIAL_CLAIM_RE = re.compile(
    r"(?i)(?:сургалтын\s*төлбөр|кредитийн\s*төлбөр|дотуур\s*байр(?:ны)?\s*(?:төлбөр|урьдчилгаа)|"
    r"ангийн\s*багш|сургуулийн\s*(?:нэмэлт\s*)?төлбөр|цахилгаан\s*тасла|тог\s*тасла|"
    r"тэтгэврийн\s*нэмэгдэл|хүүхдийн\s*мөнгө|халамжийн\s*сан|"
    r"surgaltiin\s*tulbur|angiin\s*bagsh|tog\s*tasl)"
)

TRANSFER_DEMAND_RE = re.compile(
    r"(?i)(?:шилжүүл|тушаа|байршуул|хийнэ\s*үү|хийгээч|хийчих|төлнө\s*үү|төлбөрөө\s*(?:төл|хий)|"
    r"monpay|монипэй|socialpay|qpay|shiljuul|tushaana|hiine\s*uu|tulnu\s*uu|bairshuul|dans\s*ruu|dansand)"
)

PROTECTIVE_NOTICE_RE = re.compile(
    r"(?i)(?:амжилттай\s*(?:орлоо|бүртгэгдлээ|төлөгдлөө|солигдлоо|шилжлээ|шинэчлэгдлээ)|"
    r"(?:хэрэв\s*)?та\s*(?:хийгээгүй|өөрчлөөгүй|зөвшөөрөөгүй|биш)\s*бол|"
    r"орлого\s*орлоо|зарлага\s*гарлаа|хасагдлаа|цэнэглэгдлээ|дансанд\s*(?:шилжлээ|орлоо|бүртгэгдлээ)|"
    r"(?:энэ\s*)?сарын\s*төлбөр.*гарлаа|"
    r"хэнд\s*ч\s*бүү|бүү\s*задруул|дамжуулж\s*болохгүй|хэлэх\s*хориотой|"
    r"зөвхөн\s*албан\s*ёсны\s*.*апп|тэглэгдлээ|хэвлэгдлээ|шинэчлэгдлээ|лавлах\s*утас|"
    r"amjilttai\s*(?:orloo|burtgegdlee|soligdloo)|orlogo\s*orloo|zarlaga\s*garlaa|hasagdlaa|tseneglegdlee|"
    r"ta\s*bish\s*бол|hend\s*ch\s*buu|teglegdle|hevlegdlee|shinechlegdlee)"
)

HOTLINE_RE = re.compile(r"^(?:1800|1900)\d{4}$")


def _deleet_for_alias(text: str) -> str:
    """Байгууллагын нэрийг хуурсан үсэг-тооны холимгийг (G0l0mt, MU1S, Khanb@nk) цэвэрлэнэ."""
    s = text.lower()
    # Зөвхөн URL-аас гаднах үгсийг цэвэрлэнэ
    words = re.split(r"(\s+)", s)
    cleaned: List[str] = []
    for w in words:
        if "http" in w or "." in w and "/" in w:
            cleaned.append(w)
            continue
        w2 = w.replace("0", "о" if re.search(r"[а-яөүё]", w) else "o")
        w2 = w2.replace("1", "i").replace("@", "a").replace("$", "s")
        cleaned.append(w2)
    return "".join(cleaned)


def _extract_host(url: str) -> str:
    raw = url.strip()
    if not raw.lower().startswith(("http://", "https://")):
        raw = "http://" + raw
    try:
        host = (urlparse(raw).hostname or "").lower()
        return host.removeprefix("www.")
    except ValueError:
        return ""


def _host_matches(host: str, official_domains: List[str]) -> bool:
    if not host:
        return False
    for dom in official_domains:
        d = dom.lower().removeprefix("www.")
        if host == d or host.endswith("." + d):
            return True
    return False


def _match_keyword(kw: str, lower_norm: str, deleet: str) -> bool:
    if len(kw) <= 4:
        pat = rf"(?<![а-яa-z0-9өүё]){re.escape(kw)}(?![а-яa-z0-9өүё])"
        return bool(re.search(pat, lower_norm) or re.search(pat, deleet))
    return (kw in lower_norm) or (kw in deleet)


class RegistryChecker:
    """Байгууллагын баталгаажсан данс, IBAN (MOD-97) болон домэйн тулгагч."""

    def __init__(self, registry_path: Path = DEFAULT_REGISTRY_PATH):
        self.registry_path = registry_path
        self.orgs: List[Dict] = []
        self.reload()

    def reload(self) -> None:
        if self.registry_path.exists():
            with open(self.registry_path, encoding="utf-8") as f:
                self.orgs = json.load(f)
        else:
            self.orgs = []

    def add_org(self, entry: Dict) -> Tuple[bool, str]:
        ibans = entry.get("ibans") or []
        for ib in ibans:
            if not check_iban_mod97(ib):
                return False, f"IBAN '{ib}' нь ISO 7064 MOD-97-10 шалгалтад тэнцсэнгүй."
        org_id = entry["id"].strip().upper()
        for existing in self.orgs:
            if existing["id"] == org_id:
                existing.update(entry)
                break
        else:
            self.orgs.append(entry)
        with open(self.registry_path, "w", encoding="utf-8") as f:
            json.dump(self.orgs, f, ensure_ascii=False, indent=2)
        return True, f"'{entry['name']}' амжилттай бүртгэгдлээ."

    def list_orgs(self) -> List[Dict]:
        return list(self.orgs)

    def _find_claimed_org(self, text_norm: str, deleet: str) -> Optional[Dict]:
        lower = text_norm.lower()
        best: Optional[Tuple[Tuple[int, int], Dict]] = None
        for org in self.orgs:
            is_non_bank = 1 if org.get("category") != "Банк" else 0
            for alias in org.get("aliases", []):
                al = alias.lower()
                if _match_keyword(al, lower, deleet):
                    # Банк биш байгууллага ('ШУТИС', 'МУИС' г.м.) болон банкны нэр давхцвал байгууллагыг тэргүүнд тавина
                    score = (is_non_bank, len(al))
                    if best is None or score > best[0]:
                        best = (score, org)
        return best[1] if best else None

    def _find_unregistered_org(self, lower_norm: str, deleet: str) -> Optional[str]:
        for kw, display_name in UNREGISTERED_ORG_KEYWORDS:
            if _match_keyword(kw, lower_norm, deleet):
                return display_name
        return None

    def check(self, raw_text: str, ext: Optional[EntityExtraction] = None) -> RegistryVerdict:
        if ext is None:
            ext = normalize_and_extract(raw_text)

        norm = ext.normalized_text
        lower_norm = norm.lower()
        deleet = _deleet_for_alias(norm)
        org = self._find_claimed_org(norm, deleet)

        if org is not None:
            official_ibans = {ib.upper() for ib in org.get("ibans", [])}
            official_accounts = {str(a) for a in org.get("accounts", [])}
            # IBAN доторх дотоод дансны дугаарыг давхар хүлээн зөвшөөрнө
            for ib in official_ibans:
                dom = extract_domestic_from_mn_iban(ib)
                if dom:
                    official_accounts.add(dom)
            official_domains = [d.lower() for d in org.get("official_domains", [])]
            allows_direct = bool(org.get("allows_direct_account_sms", False))
            has_transfer = bool(TRANSFER_DEMAND_RE.search(norm))
            is_protective = bool(PROTECTIVE_NOTICE_RE.search(norm)) and (
                not has_transfer or (bool(ext.urls) and all(_host_matches(_extract_host(u), official_domains) for u in ext.urls))
            )

            official_display = list(dict.fromkeys(org.get("ibans", []) + org.get("accounts", []) + official_domains))

            # 1) Холбоос (URL) шалгалт: хатуу hostname тулгалт
            allowed_portal_domains = official_domains
            if is_protective and not has_transfer:
                allowed_portal_domains = list(dict.fromkeys(
                    official_domains + [d.lower() for o in self.orgs for d in o.get("official_domains", [])]
                ))
            bad_urls = [u for u in ext.urls if not _host_matches(_extract_host(u), allowed_portal_domains)]
            if bad_urls:
                return RegistryVerdict(
                    status="MISMATCH_ALERT",
                    matched_org_id=org["id"],
                    matched_org_name=org["name"],
                    official_accounts=official_display,
                    reason_mn=(
                        f"{org['name']}-ийн нэрээр илгээсэн '{bad_urls[0]}' холбоос нь албан ёсны "
                        f"({', '.join(official_domains) or 'баталгаажсан'}) домэйнтэй таарахгүй байна!"
                    ),
                )

            # 2) Хүчингүй IBAN (MOD-97 алдаатай)
            invalid_ibans = [ib for ib, ok in ext.valid_iban_flags.items() if not ok]
            if invalid_ibans:
                return RegistryVerdict(
                    status="MISMATCH_ALERT",
                    matched_org_id=org["id"],
                    matched_org_name=org["name"],
                    official_accounts=official_display,
                    reason_mn=f"Зурвас дахь '{invalid_ibans[0]}' IBAN хяналтын орон (MOD-97) буруу байна!",
                )

            # Хэрэв зөвхөн банкны нэр байгаа бол:
            # а) бүртгэлгүй албан байгууллага эсвэл сургууль/үйлчилгээний нэхэмжлэл давхар байгаа бол түүн рүү шилжүүлнэ
            # б) хувь хүн зөвхөн өөрийн дансны банкийг ('khanbank 50k 500228282') зааж байвал хувийн данс гэж ялгана
            if org.get("category") == "Банк":
                unreg_nonbank = self._find_unregistered_org(lower_norm, deleet)
                if unreg_nonbank:
                    return RegistryVerdict(
                        status="UNREGISTERED_ORG_SHADOW",
                        matched_org_id=None,
                        matched_org_name=unreg_nonbank,
                        official_accounts=[],
                        reason_mn=(
                            f"Тулгаж чадсангүй: '{unreg_nonbank}' баталгаажсан бүртгэлд байхгүй. "
                            "Бүртгэлгүй гэдгээр нь автоматаар хаахгүй, AI утга шинжилгээгээр шийднэ."
                        ),
                    )
                if OFFICIAL_CLAIM_RE.search(norm) and (ext.accounts or ext.ibans or ext.phones or ext.urls):
                    return RegistryVerdict(
                        status="OFFICIAL_CLAIM_NO_ORG_SHADOW",
                        matched_org_id=None,
                        matched_org_name="Тодорхойгүй албан нэхэмжлэл",
                        official_accounts=[],
                        reason_mn="Тулгаж чадсангүй: Албан төлбөр нэхсэн боловч байгууллагын нэр бүртгэлд олдсонгүй — AI шалгалт руу шилжүүлнэ.",
                    )
                has_bank_pretext = bool(BANK_IMPERSONATION_PRETEXT_RE.search(norm) or BANK_IMPERSONATION_PRETEXT_RE.search(deleet))
                if not ext.urls and not has_bank_pretext and not ext.has_prompt_injection_pattern:
                    return RegistryVerdict(
                        status="PERSONAL_NO_ORG",
                        matched_org_id=None,
                        matched_org_name=None,
                        official_accounts=[],
                        reason_mn=f"Хувь хүн дансныхаа банкийг ({org['name']}) заасан энгийн харилцаа — банкны дүр эсгэсэн шинж илрээгүй.",
                    )

            # 3) IBAN болон Дотоод дансны дугаар тулгалт ("MN74... биш 5011998877" тохиолдол бүгд шалгагдана!)
            extracted_doms = list(ext.accounts)
            mismatched_ibans = [ib for ib in ext.ibans if ib.upper() not in official_ibans]
            mismatched_accs = [acc for acc in extracted_doms if acc not in official_accounts]

            if mismatched_ibans or mismatched_accs:
                # Банк/Төрийн байгууллагын энгийн орлого/зарлагын пассив мэдэгдэл ба мөнгө нэхсэн хүсэлтийг ялгана
                if not allows_direct and is_protective and not ext.urls:
                    return RegistryVerdict(
                        status="PERSONAL_NO_ORG",
                        matched_org_id=org["id"],
                        matched_org_name=org["name"],
                        official_accounts=official_display,
                        reason_mn=f"{org['name']}-ийн харилцагчийн өөрийн дансны мэдэгдэл (мөнгө шилжүүлэхийг шаардаагүй).",
                    )
                bad_acc = (mismatched_ibans + mismatched_accs)[0]
                return RegistryVerdict(
                    status="MISMATCH_ALERT",
                    matched_org_id=org["id"],
                    matched_org_name=org["name"],
                    official_accounts=official_display,
                    reason_mn=(
                        f"Энэ {bad_acc} данс нь {org['name']}-ийн баталгаажсан төлбөрийн данстай "
                        f"({', '.join(org.get('ibans', []) + org.get('accounts', [])) or 'Зөвхөн QPay'}) таарахгүй байна. "
                        f"Байгууллагын албан ёсны сувгаар нягтална уу."
                    ),
                )

            # 4) Байгууллагын нэрээр гар утасны дугаар / хэтэвч рүү мөнгө нэхэх шалгалт
            non_hotline_phones = [p for p in ext.phones if not HOTLINE_RE.fullmatch(p)]
            if non_hotline_phones and has_transfer:
                return RegistryVerdict(
                    status="MISMATCH_ALERT",
                    matched_org_id=org["id"],
                    matched_org_name=org["name"],
                    official_accounts=official_display,
                    reason_mn=(
                        f"{org['name']}-ийн төлбөрийг {non_hotline_phones[0]} гар утасны дугаар/хэтэвч рүү шилжүүлэхийг шаарджээ. "
                        "Байгууллагын баталгаажсан данстай таарахгүй байна!"
                    ),
                )

            # 5) Бүх данс, IBAN эсвэл албан ёсны домэйн/лавлах таарсан
            if ext.ibans or ext.accounts:
                matched_item = (ext.ibans + ext.accounts)[0]
                return RegistryVerdict(
                    status="MATCHED",
                    matched_org_id=org["id"],
                    matched_org_name=org["name"],
                    official_accounts=official_display,
                    reason_mn=f"Данс таарлаа: {matched_item} нь {org['name']}-ийн баталгаажсан бүртгэлтэй тохирч байна.",
                )
            if ext.urls:
                return RegistryVerdict(
                    status="MATCHED",
                    matched_org_id=org["id"],
                    matched_org_name=org["name"],
                    official_accounts=official_display,
                    reason_mn=f"Домэйн таарлаа: {org['name']}-ийн албан ёсны хаяг баталгаажлаа.",
                )
            return RegistryVerdict(
                status="MATCHED" if is_protective else "PERSONAL_NO_ORG",
                matched_org_id=org["id"],
                matched_org_name=org["name"],
                official_accounts=official_display,
                reason_mn=f"{org['name']}-ийн бүртгэлтэй мэдэгдэл (данс/линкийн зөрүү илрээгүй).",
            )

        # Бүртгэлтэй байгууллага олдоогүй бол бүртгэлгүй байгууллага эсэхийг шалгана
        unreg_nonbank = self._find_unregistered_org(lower_norm, deleet)
        if unreg_nonbank:
            return RegistryVerdict(
                status="UNREGISTERED_ORG_SHADOW",
                matched_org_id=None,
                matched_org_name=unreg_nonbank,
                official_accounts=[],
                reason_mn=(
                    f"Тулгаж чадсангүй: '{unreg_nonbank}' баталгаажсан бүртгэлд байхгүй. "
                    "Бүртгэлгүй гэдгээр нь автоматаар хаахгүй, AI утга шинжилгээгээр шийднэ."
                ),
            )

        if OFFICIAL_CLAIM_RE.search(norm) and (ext.accounts or ext.ibans or ext.phones or ext.urls):
            return RegistryVerdict(
                status="OFFICIAL_CLAIM_NO_ORG_SHADOW",
                matched_org_id=None,
                matched_org_name="Тодорхойгүй албан нэхэмжлэл",
                official_accounts=[],
                reason_mn="Тулгаж чадсангүй: Албан төлбөр нэхсэн боловч байгууллагын нэр бүртгэлд олдсонгүй — AI шалгалт руу шилжүүлнэ.",
            )

        # Бүртгэлд ороогүй бусад банкны нэр зөвхөн банкны дүр эсгэл/линктэй үед л сэжигтэй
        for kw, display_name in UNREGISTERED_BANK_KEYWORDS:
            if _match_keyword(kw, lower_norm, deleet):
                if ext.urls or BANK_IMPERSONATION_PRETEXT_RE.search(norm) or BANK_IMPERSONATION_PRETEXT_RE.search(deleet):
                    return RegistryVerdict(
                        status="UNREGISTERED_ORG_SHADOW",
                        matched_org_id=None,
                        matched_org_name=display_name,
                        official_accounts=[],
                        reason_mn=(
                            f"Тулгаж чадсангүй: '{display_name}' туршилтын бүртгэлд байхгүй бөгөөд "
                            "банкны нэрээр анхааруулга эсвэл холбоос илгээсэн байна — AI шинжилгээгээр шийднэ."
                        ),
                    )
                break

        return RegistryVerdict(
            status="PERSONAL_NO_ORG",
            matched_org_id=None,
            matched_org_name=None,
            official_accounts=[],
            reason_mn="Байгууллагын нэр бариагүй энгийн хувь хүний зурвас тул дансны бүртгэлээр хязгаарлахгүй.",
        )
