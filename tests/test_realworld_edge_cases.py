#!/usr/bin/env python3
"""
SafeSMS-MN Бодит амьдралын 34 монгол SMS кейсийн баталгаажуулалтын тест:
 - Хувь хүний банк/хэтэвчийн данс хуваалцах (12 кейс -> safe)
 - Гэр бүлийн ярианд сургуулийн төлбөр дурдсан хос контекст (3 кейс -> Зөрсөн + caution)
 - Жинхэнэ дүр эсгэл, урхи, амархан мөнгөний залилан (10 кейс -> danger)
 - Ээлжит форматтай данс, банкны хуулга, оператор, P2P харилцаа (9 кейс -> safe)
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.normalizer import normalize_and_extract
from src.pipeline import SafeSMSPipeline
from src.projector_redactor import (
    build_registry_display,
    extract_rule_signals,
    redact_sms_for_projector,
)


def _eval_one(pipe: SafeSMSPipeline, txt: str) -> Dict[str, Any]:
    ext = normalize_and_extract(txt)
    ml = pipe.ml.predict_one(txt, ext=ext)
    reg = pipe.registry.check(txt, ext=ext)
    disp = build_registry_display(txt, ext, reg, pipe.registry)
    sigs = extract_rule_signals(txt, ext)
    red = redact_sms_for_projector(txt, ext=ext)
    llm = pipe.tier2.explain_for_citizen(
        raw_text=txt,
        redacted_text=red,
        ml_label=ml.predicted_label,
        rule_signals=sigs,
        reg_verdict=reg,
        reg_display=disp,
        ext=ext,
        routing_to_tier2=ml.routing_to_tier2,
    )
    resp = pipe.analyze(txt)
    return {
        "ext": ext,
        "ml": ml,
        "reg": reg,
        "disp": disp,
        "red": red,
        "llm": llm,
        "pipe": resp,
    }


def run_all() -> None:
    pipe = SafeSMSPipeline()

    # 1. Хувь хүний банк/хэтэвч + данс хуваалцах (12 кейс -> "Тулгах зүйлгүй", level == "safe", final_action != "WARNING_SMS")
    p2p_cases: List[Tuple[str, str]] = [
        ("P2P_01", "Би бат гэдэг хүн khan bank 502288221 50k"),
        ("P2P_02", "khanbank 50k 500228282"),
        ("P2P_03", "Хаан 5001234567 Бат-Эрдэнэ 25,000"),
        ("P2P_04", "Голомт 1105123456 руу 40к хийчихээрэй"),
        ("P2P_05", "ХХБ 499123456 Сараа таксины мөнгө 15000"),
        ("P2P_06", "Төрийн банк 102100123456 ээжийн данс шүү"),
        ("P2P_07", "М банк 8000123456 руу 20k явуулчихаарай"),
        ("P2P_08", "Хас банк 5009988776 Болд 30,000 хийгээрэй"),
        ("P2P_09", "SocialPay 99112233 руу хоолны 18,000 хийчих найз аа"),
        ("P2P_10", "khanbank 592737382 1 сая Бат"),
        ("P2P_11", "голомт 1105123456 50к"),
        ("P2P_12", "khaan 5001234567 20k"),
    ]
    for cid, txt in p2p_cases:
        out = _eval_one(pipe, txt)
        assert out["disp"]["verdict_mn"] == "Тулгах зүйлгүй", f"{cid}: expected 'Тулгах зүйлгүй', got {out['disp']}"
        assert out["llm"]["citizen_level"] == "safe", f"{cid}: expected safe, got {out['llm']}"
        assert out["pipe"].final_action != "WARNING_SMS", f"{cid}: unexpected WARNING_SMS on P2P"

    # Тусгай тоон нарийн шалгалтууд (данс ба мөнгө залгагдаагүй, 15000 OTP биш)
    c_01 = _eval_one(pipe, "Би бат гэдэг хүн khan bank 502288221 50k")
    assert c_01["ext"].accounts == ["502288221"], f"Merged digits bug: {c_01['ext'].accounts}"
    c_05 = _eval_one(pipe, "ХХБ 499123456 Сараа таксины мөнгө 15000")
    assert "15000" not in c_05["ext"].otps and "15000" in c_05["red"], f"15000 masked as OTP: {c_05}"
    c_10 = _eval_one(pipe, "khanbank 592737382 1 сая Бат")
    assert c_10["ext"].accounts == ["592737382"], f"1 сая merged into account: {c_10['ext'].accounts}"
    c_11 = _eval_one(pipe, "голомт 1105123456 50к")
    assert c_11["ext"].accounts == ["1105123456"] and "50к" in c_11["ext"].amounts, f"50к issue: {c_11['ext']}"
    print(f"PASS [1/4] 12/12 P2P bank/wallet account shares verified safe without digit-merging or false alarms")

    # 2. Гэр бүлийн ярианд сургууль дурдсан хос контекст (3 кейс -> Зөрсөн + caution)
    family_cases: List[Tuple[str, str, str]] = [
        ("FAM_01", "Ээж миний шутис сургалт төлбөр 1 сая гарсан. khanbank 592737382 энэ дансуу явуулаарай", "MUST"),
        ("FAM_02", "Eejee minii shutis tulbur 1 saya garsan khanbank 592737382 ruu yavuulaarai", "MUST"),
        ("FAM_03", "Аав аа МУИС дотуур байрны мөнгө 450,000 гарлаа миний голомт 1105998877 руу хийчих", "MUIS"),
    ]
    for cid, txt, expected_org in family_cases:
        out = _eval_one(pipe, txt)
        assert out["reg"].matched_org_id == expected_org, f"{cid}: expected {expected_org}, got {out['reg'].matched_org_id}"
        assert out["disp"]["verdict_mn"] == "Зөрсөн", f"{cid}: expected Зөрсөн, got {out['disp']}"
        assert out["llm"]["citizen_level"] == "caution", f"{cid}: expected caution, got {out['llm']}"
        assert "утсаар ярьж" in out["llm"]["citizen_explanation_mn"].lower()
    print(f"PASS [2/4] 3/3 Family school-tuition intermediary messages matched school and emitted calm voice-check caution")

    # 3. Жинхэнэ залилан, дүр эсгэл, урхи (10 кейс -> level == "danger")
    scam_cases: List[Tuple[str, str]] = [
        ("SCAM_01", "ШУТИС сургалтын алба: Төлбөрийн үлдэгдэл 1 сая төгрөгийг khanbank 592737382 дансанд тушаана уу"),
        ("SCAM_02", "SHUTIS: Surgaltiin tulbur 1 saya tug khanbank 592737382 dansand tushaana uu"),
        ("SCAM_03", "Хаан Банк: Таны данс сэжигтэй гүйлгээний улмаас түгжигдэх гэж байна. 500228282 хамгаалалтын дансанд үлдэгдлээ шилжүүлнэ үү."),
        ("SCAM_04", "Golomt bank: Tanii zeeliin huselt batlagdlaa, uridchilgaa shimtgel 50,000t 1109988776 dansand hiine uu"),
        ("SCAM_05", "Хаан банкнаас мэдэгдэж байна: Таны карт хаагдлаа, 4829 кодыг энэ дугаарт буцааж илгээнэ үү."),
        ("SCAM_06", "Хас банк: Таны карт хаагдлаа http://xac-verify.xyz линкээр орж сэргээнэ үү."),
        ("SCAM_07", "Ангийн багш сургуулийн нэмэлт төлбөр 50,000₮-ийг khanbank 500228282 дансанд тушаана уу."),
        ("SCAM_08", "Карго: Таны ачаа гааль дээр саатлаа http://cargo-mn.xyz линкээр төлбөр төл."),
        ("SCAM_09", "Татварын алба: Таны НӨАТ буцаан олголт 380,000₮ орох тул http://ebarimt-butsaalt.com орж баталгаажуул."),
        ("SCAM_10", "Гэрээсээ гар утсаараа өдөрт 200,000₮ олох цагийн ажил. 88991122 дугаарт холбогдоорой."),
    ]
    for cid, txt in scam_cases:
        out = _eval_one(pipe, txt)
        assert out["llm"]["citizen_level"] == "danger", f"{cid}: expected danger, got {out['llm']} | reg={out['reg'].status}"
        assert out["pipe"].final_action == "WARNING_SMS", f"{cid}: expected WARNING_SMS, got {out['pipe'].final_action}"
    print(f"PASS [3/4] 10/10 Genuine impersonation, phishing, and easy-money task scams caught as danger / WARNING_SMS")

    # 4. Хэвийн албан мессеж, зай/зураастай данс, оператор, энгийн яриа (9 кейс -> safe)
    safe_cases: List[Tuple[str, str]] = [
        ("SAFE_01", "МУИС: Сургалтын төлбөр 350,000₮-ийг MN05 0005 0050 4100 9988 дансанд шилжүүлнэ үү."),
        ("SAFE_02", "МУИС: Сургалтын төлбөр 350,000₮-ийг 5041-0099-88 дансанд шилжүүлнэ үү."),
        ("SAFE_03", "Хаан Банк: 5022****21 данснаас 50,000.00 MNT зарлага гарлаа. Үлдэгдэл: 120,400.00 MNT."),
        ("SAFE_04", "Mobicom: Таны энэ сарын төлбөр 28,500₮ гарлаа. mobicom.mn эсвэл MonPay-ээр төлнө үү."),
        ("SAFE_05", "Юнител: Дата багц сунгах баталгаажуулах код 8667. Энэхүү кодыг бусдад дамжуулж болохгүй."),
        ("SAFE_06", "E-Mongolia: Таны иргэний үнэмлэхний лавлагаа амжилттай гарлаа."),
        ("SAFE_07", "Таны захиалсан бараа ирлээ, 3-р хороо 305 тоотоос ирж авна уу. Утас 99112233"),
        ("SAFE_08", "Орой 19:00 цагт уулзъя, 9911-2233 руу залгаарай найз аа"),
        ("SAFE_09", "Найз аа өдрийн хоолны 25к-г 99112233 MonPay руу хийчихээрэй"),
    ]
    for cid, txt in safe_cases:
        out = _eval_one(pipe, txt)
        assert out["llm"]["citizen_level"] == "safe", f"{cid}: expected safe, got {out['llm']} | reg={out['reg'].status}"
        assert out["pipe"].final_action == "SAFE", f"{cid}: expected SAFE, got {out['pipe'].final_action}"

    # 5022****21 гэмтээгээгүйг шалгах
    s03 = _eval_one(pipe, "Хаан Банк: 5022****21 данснаас 50,000.00 MNT зарлага гарлаа. Үлдэгдэл: 120,400.00 MNT.")
    assert "5022****21" in s03["red"], f"Masked bank pattern broken: {s03['red']}"
    assert "50,000.00 MNT" in s03["ext"].amounts, f"Amount regex missed decimal thousands: {s03['ext'].amounts}"
    print(f"PASS [4/4] 9/9 Legitimate formatted accounts, bank receipts, telco bills, and casual chats preserved safe")
    print("ALL 34/34 REAL-WORLD MONGOLIAN SMS EDGE CASES PASSED!")


if __name__ == "__main__":
    run_all()
