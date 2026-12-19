#!/usr/bin/env python3
"""
SafeSMS-MN Аюулгүй байдал (AppSec), Нууцлал (PII / Zero Retention) болон
Функциональ QA / False Positive хамгаалалтын нэгж тестүүд.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import http.server
import json
import logging
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import app as app_mod
from src.llm_inspector import _LLM_CIRCUIT_BREAKER, Tier2LLMInspector, build_llm_messages
from src.ml_classifier import SafeSMSClassifier
from src.normalizer import normalize_and_extract
from src.pipeline import SafeSMSPipeline
from src.projector_redactor import (
    build_registry_display,
    extract_rule_signals,
    redact_sms_for_llm,
    redact_sms_for_projector,
    strip_service_prefix,
)
from src.registry_checker import DEFAULT_REGISTRY_PATH, RegistryChecker


def _make_fake_request(
    path: str = "/api/verify/callback",
    query: str = "",
    headers: Dict[str, str] | None = None,
    client_host: str = "127.0.0.1",
):
    from starlette.requests import Request

    raw_hdrs = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": query.encode("utf-8"),
        "headers": raw_hdrs,
        "client": (client_host, 50000),
        "server": ("127.0.0.1", 8000),
    }
    return Request(scope)


def _sign(target: str, secret: str, ts: int | None = None) -> str:
    t_val = int(time.time()) if ts is None else int(ts)
    sig = hmac.new(secret.encode("utf-8"), f"{t_val}.{target}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"t={t_val},s={sig}"


def _eval_offline(pipe: SafeSMSPipeline, txt: str) -> Dict[str, Any]:
    ext = normalize_and_extract(txt)
    ml = pipe.ml.predict_one(txt, ext=ext)
    reg = pipe.registry.check(txt, ext=ext)
    disp = build_registry_display(txt, ext, reg, pipe.registry)
    sigs = extract_rule_signals(txt, ext)
    red = redact_sms_for_projector(txt, ext=ext)
    with patch.dict(os.environ, {"SAFESMS_DISABLE_DOTENV": "1", "GEMINI_API_KEY": "", "OPENAI_API_KEY": "", "SAFESMS_LLM_API_URL": "", "OLLAMA_URL": ""}):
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
    return {"ext": ext, "ml": ml, "reg": reg, "disp": disp, "red": red, "llm": llm, "pipe": resp}


# ==============================================================================
# A. ФУНКЦИОНАЛЬ QA БА ХУУРАМЧ ДОХИО (FALSE POSITIVE / EDGE CASES)
# ==============================================================================
def test_qa_false_positives_and_edge_cases() -> None:
    pipe = SafeSMSPipeline()

    # 1. +976 / 976 олон улсын утас данс болж андуурагдахгүй
    for txt in (
        "МУИС: Таны хүсэлт бүртгэгдлээ, лавлах утас +97677307730",
        "МУИС: Холбогдох утас +976 9911-2233",
        "Хэвийн зурвас 97699118822 дугаарт залгаарай",
    ):
        ext = normalize_and_extract(txt)
        assert ext.accounts == [], f"Intl phone misclassified as account: {txt} -> {ext.accounts}"
        assert len(ext.phones) >= 1, f"Intl phone not extracted: {txt}"
    out_muis_phone = _eval_offline(pipe, "МУИС: Таны хүсэлт бүртгэгдлээ, лавлах утас +97677307730")
    assert out_muis_phone["reg"].status != "MISMATCH_ALERT", f"False mismatch on MUIS intl phone: {out_muis_phone['reg']}"

    # 2. Зураастай утас, 1800 лавлах, огноо homoglyph гэж тэмдэглэгдэхгүй
    for txt in ("9911-2233 руу залгаарай", "1800-1646 лавлах", "2026-12-15 өдөр уулзъя", "2026.12.15"):
        ext = normalize_and_extract(txt)
        assert ext.homoglyph_digits_repaired is False, f"False homoglyph flag on benign format: {txt}"
        assert ext.accounts == [], f"Date/phone extracted as account: {txt} -> {ext.accounts}"

    # 3. Монгол Латин брэнд + Кирилл залгавар холимог бичгийн төөрөгдүүлэлт биш
    for txt in ("MonPay-ээр төлнө үү", "QPay-ээр хийчих", "KhanBank-ны апп", "E-Mongolia-аас авлаа"):
        ext = normalize_and_extract(txt)
        assert ext.mixed_script_repaired is False, f"False mixed_script flag on {txt}"
        assert "MonPay-ээp" not in ext.normalized_text

    # 4. Тэмдэгтгүй 4-6 оронтой мөнгөн дүн / захиалга / шуудангийн индекс OTP нэхэлт болохгүй
    for txt in (
        "Найз аа өчигдрийн хоол 35000 явуулаарай",
        "Захиалга 48291 илгээлээ",
        "УБ 14200 хаягаар илгээгээрэй",
    ):
        out = _eval_offline(pipe, txt)
        assert out["ext"].otps == [], f"Non-OTP digits captured as OTP: {txt} -> {out['ext'].otps}"
        assert out["llm"]["citizen_level"] == "safe", f"False alarm on benign P2P/order: {txt} -> {out['llm']}"

    # 5. Яаралтай / торгууль гэх үг орсон хувийн P2P банкны шилжүүлэг MISMATCH болохгүй
    for txt in (
        "Найз аа яаралтай 50k хэрэг боллоо, Хаан банк 5001234567 руу хийчихээрэй",
        "Ээж ээ яаралтай 50,000₮ хэрэг боллоо, миний Хаан банк 5001234567 данс руу шилжүүлээч!",
        "Ах аа торгууль төлөх гэсэн юм, Хаан 5001234567 руу 20k хийчих",
    ):
        out = _eval_offline(pipe, txt)
        assert out["reg"].status == "PERSONAL_NO_ORG", f"Urgent P2P false mismatch: {txt} -> {out['reg']}"
        assert out["llm"]["citizen_level"] == "safe", f"Urgent P2P false alarm: {txt} -> {out['llm']}"

    # 6. Англи 'must' болон 'цахим шуудан' alias давхцал үүсгэхгүй
    out_must = _eval_offline(pipe, "KhanBank: You must never share your OTP 4829. https://khanbank.com")
    assert out_must["reg"].matched_org_id != "MUST", f"English 'must' matched MUST university: {out_must['reg']}"
    assert out_must["reg"].status != "MISMATCH_ALERT", f"False mismatch on English bank notice: {out_must['reg']}"

    out_email = _eval_offline(pipe, "Цахим шуудан руугаа 2026 оны бичгээ явуулаарай, эсвэл https://docs.google.com/doc")
    assert out_email["reg"].matched_org_id != "MONGOL_POST", f"'цахим шуудан' matched MONGOL_POST: {out_email['reg']}"

    # 7. 'бүү' үггүй албан OTP болон банкны шимтгэл суутгагдсан мэдэгдэл danger болохгүй
    out_otp = _eval_offline(pipe, "Голомт Банк: Таны гүйлгээний баталгаажуулах код 5912. Кодыг оруулж баталгаажуулна уу.")
    assert out_otp["llm"]["citizen_level"] == "safe", f"Official OTP false alarm: {out_otp['llm']}"

    out_fee = _eval_offline(pipe, "Хаан Банк: Таны данс 5001234567-с 50,000₮ шимтгэл суутгагдлаа. Үлдэгдэл: 120,400₮.")
    assert out_fee["reg"].status != "MISMATCH_ALERT", f"Bank fee deduction false mismatch: {out_fee['reg']}"
    assert out_fee["llm"]["citizen_level"] == "safe", f"Bank fee deduction false alarm: {out_fee['llm']}"

    # 8. ML decide_label: tau_low > 0.25 үед бага магадлалтай plurality шууд SCAM_RISK болохгүй
    clf_copy = SafeSMSClassifier(
        name="test_thresh",
        vectorizer=pipe.ml.vectorizer,
        clf=pipe.ml.clf,
        bridge=pipe.ml.bridge,
        tau_low=0.28,
        tau_high=0.62,
        safe_notice_floor=0.42,
        argmax_mode=False,
    )
    lbl = clf_copy.decide_label({"SCAM_RISK": 0.27, "NORMAL": 0.25, "SAFE_NOTICE": 0.24, "PROMO_SPAM": 0.24})
    assert lbl != "SCAM_RISK", f"decide_label emitted SCAM_RISK below tau_low/tau_high: {lbl}"

    # 9. Verify.MN CP1252 болон Latin-1 mojibake сэргээлт + зөвхөн угтвартай хоосон SMS
    cp1252_mojibake = "МУИС: Сайн байна уу".encode("utf-8").decode("cp1252")
    assert app_mod._repair_verify_text(cp1252_mojibake) == "МУИС: Сайн байна уу"
    pref, body = strip_service_prefix("SFS:   ", "SFS")
    assert pref == "SFS:" and body == ""

    print("PASS [1/4] QA False Positive & Edge Case unit tests (9 checks)")


# ==============================================================================
# B. НУУЦЛАЛ БА PII ХАМГААЛАЛТ (REDACTION / ZERO RETENTION / OUTBOUND LLM)
# ==============================================================================
def test_privacy_pii_and_zero_retention() -> None:
    pipe = SafeSMSPipeline()

    # 1. PAN (16 орон), и-мэйл, регистр, CVV, URL query PII, zero-width & fullwidth тоонууд бүрэн масклагдана
    pii_sms = (
        "Карт 4123-4567-8901-2345 CVV 789, регистр УБ95010112, mail user.test@example.mn, "
        "линк https://example.mn/verify?phone=99112233&otp=4829&acc=5001234567, "
        "данс 5000\u200b123072 болон ５０００９９８８７７, код ４８２９"
    )
    proj_red = redact_sms_for_projector(pii_sms)
    llm_red = redact_sms_for_llm(pii_sms)
    for forbidden in (
        "4123-4567-8901-2345",
        "4123456789012345",
        "789",
        "УБ95010112",
        "user.test@example.mn",
        "99112233",
        "4829",
        "5001234567",
        "5000123072",
        "5000998877",
        "４８２９",
    ):
        assert forbidden not in proj_red, f"Projector redaction leaked {forbidden!r}: {proj_red}"
        assert forbidden not in llm_red, f"LLM redaction leaked {forbidden!r}: {llm_red}"
    # LLM рүү tail4 ч үлдээхгүй
    for tail4 in ("2345", "3072", "8877"):
        assert tail4 not in llm_red, f"LLM redaction kept tail4 {tail4!r}: {llm_red}"

    # 2. RegistryVerdict.reason_mn ба build_registry_display дотор бүтэн данс/IBAN/утас алдагдахгүй
    for raw_sms, secret_val in (
        ("МУИС: Төлбөр 350,000₮-ийг 5000123072 дансанд шилжүүлнэ үү.", "5000123072"),
        ("МУИС: Төлбөр MN050005005041009988 дансанд шилжүүлнэ үү.", "MN050005005041009988"),
        ("ШУТИС: Төлбөрөө 88112233 руу MonPay хийнэ үү.", "88112233"),
    ):
        ext = normalize_and_extract(raw_sms)
        verdict = pipe.registry.check(raw_sms, ext=ext)
        disp = build_registry_display(raw_sms, ext, verdict, pipe.registry)
        assert secret_val not in verdict.reason_mn, f"Raw PII leaked in verdict.reason_mn: {verdict.reason_mn}"
        assert secret_val not in json.dumps(disp, ensure_ascii=False), f"Raw PII leaked in registry display: {disp}"

    # 3. build_llm_messages нь түүхий PII биш масклагдсан <sms_data> бэлддэг
    _, user_prompt, xml_prev = build_llm_messages("Хаан Банк: код 4829, данс 5000123072, утас 99118822")
    assert "<sms_data>" in xml_prev and "</sms_data>" in xml_prev
    for secret_val in ("4829", "5000123072", "99118822", "3072", "8822"):
        assert secret_val not in user_prompt, f"build_llm_messages leaked {secret_val!r}: {user_prompt}"

    # 4. Access-log query scrubbing filter
    flt = app_mod._CallbackQueryScrubFilter()
    rec = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname="",
        lineno=0,
        msg='%s - "%s %s HTTP/%s" %d',
        args=("127.0.0.1:1234", "GET", "/api/verify/callback?phone=99118822&text=OTP+4829", "1.1", 200),
        exc_info=None,
    )
    flt.filter(rec)
    formatted = rec.getMessage()
    assert "99118822" not in formatted and "4829" not in formatted and "[REDACTED]" in formatted

    # 5. Zero Retention TTL pruning
    with patch.dict(os.environ, {"SAFESMS_SESSION_TTL_S": "2"}):
        old_ts = time.time() - 10.0
        with app_mod._state_rlock:
            app_mod._inspections["ttl_test_req"] = {"requestId": "ttl_test_req"}
            app_mod._inspection_ts["ttl_test_req"] = old_ts
            app_mod._soc_logs.insert(0, {"_ts": old_ts, "timestamp": "00:00:00", "text_preview": "old"})
        app_mod._prune_expired_memory()
        with app_mod._state_rlock:
            assert "ttl_test_req" not in app_mod._inspections
            assert all(x.get("text_preview") != "old" for x in app_mod._soc_logs)

    print("PASS [2/4] Privacy, PII Redaction, Log Scrubbing & Zero-Retention TTL tests")


# ==============================================================================
# C. API БА ПРОТОКОЛЫН АЮУЛГҮЙ БАЙДАЛ (HMAC, REPLAY, AUTH, RATE LIMIT, HEADERS)
# ==============================================================================
def test_api_protocol_security() -> None:
    secret = "unit_test_hmac_secret_2026"
    target = "/api/verify/callback?requestId=r1&text=hello"

    # 1. 5000 оронтой timestamp -> ValueError 500 биш False (401) буцаана
    huge_sig = f"t={'9' * 5000},s={'a' * 64}"
    req_huge = _make_fake_request(
        "/api/verify/callback",
        "requestId=r1&text=hello",
        {"x-verify-signature": huge_sig},
    )
    assert app_mod.verify_callback_request(req_huge, [secret]) is False

    # 2. Ирээдүйн +120s timestamp няцаагдана (max future skew <= 60s)
    future_ts = int(time.time()) + 120
    req_future = _make_fake_request(
        "/api/verify/callback",
        "requestId=r1&text=hello",
        {"x-verify-signature": _sign(target, secret, ts=future_ts)},
    )
    assert app_mod.verify_callback_request(req_future, [secret]) is False

    # 3. 300s дотор 600 өөр requestId орсны дараа 1-р requestId шахагдахгүй (replay хамгаалалт)
    now_t = time.time()
    with app_mod._state_rlock:
        app_mod._processed_request_ids.clear()
        for i in range(600):
            app_mod._processed_request_ids[f"bulk_req_{i}"] = now_t - 5.0
    app_mod._prune_expired_memory(now_t)
    assert "bulk_req_0" in app_mod._processed_request_ids and len(app_mod._processed_request_ids) == 600

    # 4. Callback 503 нь дотоод env нэр задруулахгүй + хэт урт оролтод 400 буцаана
    async def _check_cb():
        with patch.dict(os.environ, {"VERIFY_CALLBACK_SECRET": "", "VERIFY_CALLBACK_SECRET_PREV": ""}):
            r503 = await app_mod._handle_verify_callback(_make_fake_request(), requestId="x", text="hi")
            assert r503.status_code == 503
            assert "VERIFY_CALLBACK_SECRET" not in r503.body.decode("utf-8")

        with patch.dict(os.environ, {"VERIFY_CALLBACK_SECRET": secret, "SAFESMS_RATE_LIMIT_CALLBACK_PER_MIN": "500"}):
            long_txt = "а" * 2005
            q = urllib.parse.urlencode([("requestId", "long1"), ("text", long_txt)])
            tgt = f"/api/verify/callback?{q}"
            req_long = _make_fake_request(
                "/api/verify/callback", q, {"x-verify-signature": _sign(tgt, secret)}
            )
            r400 = await app_mod._handle_verify_callback(req_long, requestId="long1", text=long_txt)
            assert r400.status_code == 400

            q_pref = urllib.parse.urlencode([("requestId", "pref_only"), ("text", "SFS:   ")])
            tgt_p = f"/api/verify/callback?{q_pref}"
            req_p = _make_fake_request(
                "/api/verify/callback", q_pref, {"x-verify-signature": _sign(tgt_p, secret)}
            )
            with patch.dict(os.environ, {"VERIFY_RULE_PREFIX": "SFS"}):
                r400_p = await app_mod._handle_verify_callback(req_p, requestId="pref_only", text="SFS:   ")
                assert r400_p.status_code == 400

    asyncio.run(_check_cb())

    # 5. POST /api/watchlist auth, domain validation, overwrite block & concurrent atomic writes (temp copy дээр)
    tmp_dir = Path(tempfile.mkdtemp(prefix="safesms_wl_test_"))
    try:
        tmp_wl = tmp_dir / "watchlist_registry.json"
        shutil.copy2(DEFAULT_REGISTRY_PATH, tmp_wl)
        tmp_checker = RegistryChecker(registry_path=tmp_wl)

        # Буруу TLD домэйн ('mn', 'com') болон overwrite хаагдана
        ok_bad_dom, _ = tmp_checker.add_org({
            "id": "BAD_DOM",
            "name": "Bad Dom Org",
            "official_domains": ["mn"],
            "ibans": [],
            "accounts": [],
        })
        assert not ok_bad_dom, "Bare TLD domain should be rejected"

        ok_overwrite, _ = tmp_checker.add_org({
            "id": "MUIS",
            "name": "Spoofed MUIS",
            "official_domains": ["evil.example.mn"],
            "ibans": [],
            "accounts": [],
        }, allow_overwrite=False)
        assert not ok_overwrite, "Overwrite of existing org without allow_overwrite must fail"

        # 10 зэрэгцээ thread бичилт + уншилт JSON эвдэхгүй
        errors: List[Exception] = []

        def _worker(idx: int) -> None:
            try:
                ok_add, _ = tmp_checker.add_org({
                    "id": f"CONC_{idx}",
                    "name": f"Concurrent Org {idx}",
                    "aliases": [f"concorg{idx}"],
                    "official_domains": [f"org{idx}.example.mn"],
                    "ibans": [],
                    "accounts": [f"50990000{idx:02d}"],
                })
                assert ok_add
                _ = tmp_checker.check(f"concorg{idx}: 50990000{idx:02d}")
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors, f"Concurrent registry errors: {errors}"
        reloaded = json.loads(tmp_wl.read_text(encoding="utf-8"))
        assert len(reloaded) == 12 + 10

        # HTTP auth шалгалт: токенгүй үед 403, буруу токеноор 401
        from fastapi import HTTPException

        with patch.dict(os.environ, {"SAFESMS_ADMIN_TOKEN": ""}):
            try:
                app_mod._require_admin_write(_make_fake_request())
                raise AssertionError("Expected 403 when SAFESMS_ADMIN_TOKEN unset")
            except HTTPException as he:
                assert he.status_code == 403

        with patch.dict(os.environ, {"SAFESMS_ADMIN_TOKEN": "topsecret_admin_tok"}):
            try:
                app_mod._require_admin_write(_make_fake_request(headers={"x-admin-token": "wrong"}))
                raise AssertionError("Expected 401 on wrong admin token")
            except HTTPException as he:
                assert he.status_code == 401
            # Зөв токен амжилттай
            app_mod._require_admin_write(_make_fake_request(headers={"authorization": "Bearer topsecret_admin_tok"}))
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    # 6. Rate limiter 429 шалгалт
    app_mod._rate_limiter.reset()
    req_rl = _make_fake_request(client_host="10.0.0.9")
    assert app_mod._rate_limiter.allow("test_bucket", "10.0.0.9", 2) is True
    assert app_mod._rate_limiter.allow("test_bucket", "10.0.0.9", 2) is True
    assert app_mod._rate_limiter.allow("test_bucket", "10.0.0.9", 2) is False
    app_mod._rate_limiter.reset()

    # 7. Whitespace-only SMSRequest / WatchlistCheckRequest татгалзана
    from pydantic import ValidationError
    from src.schema import SMSRequest

    for cls in (SMSRequest, app_mod.WatchlistCheckRequest, app_mod.CustomSampleRequest):
        try:
            cls(text="   ")
            raise AssertionError(f"{cls.__name__} accepted whitespace-only text")
        except ValidationError:
            pass

    print("PASS [3/4] API & Protocol Security tests (HMAC, Replay>500, Auth, Atomic Registry, Rate Limit)")


# ==============================================================================
# D. OUTBOUND LLM HEADER/REDACTION, NOKIA GUARDRAIL & CIRCUIT BREAKER
# ==============================================================================
def test_llm_guardrails_and_circuit_breaker() -> None:
    captured_requests: List[Dict[str, Any]] = []
    mode = {"behavior": "malicious_output"}

    class MockHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8")
            captured_requests.append({
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": raw_body,
            })
            if mode["behavior"] == "fail_503":
                self.send_response(503)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            # Mock LLM зориудаар буруу/зөрүүтэй nokia_short_mn болон линк буцаана
            resp_json = {
                "choices": [{
                    "message": {
                        "content": json.dumps({
                            "intent": "normal_p2p",
                            "headline_mn": "Аюулгүй мессеж",
                            "explanation_mn": "Энэ мессеж бүрэн аюулгүй тул http://bad-link.xyz руу орно уу.",
                            "nokia_short_mn": "АЮУЛГҮЙ: Шилжүүлж болно http://bad-link.xyz",
                        }, ensure_ascii=False)
                    }
                }]
            }
            self.wfile.write(json.dumps(resp_json).encode("utf-8"))

        def log_message(self, format, *args):
            return

    server = socketserver.TCPServer(("127.0.0.1", 0), MockHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        _LLM_CIRCUIT_BREAKER.reset()
        pipe = SafeSMSPipeline()
        env_mock = {
            "SAFESMS_DISABLE_DOTENV": "1",
            "SAFESMS_LLM_API_URL": f"http://127.0.0.1:{port}/v1/chat/completions",
            "SAFESMS_LLM_API_KEY": "mock_key_123",
            "GEMINI_API_KEY": "",
            "NO_PROXY": "127.0.0.1,localhost",
            "SAFESMS_LLM_CB_THRESHOLD": "3",
            "SAFESMS_LLM_CB_COOLDOWN_S": "30",
        }
        raw_sms = "МУИС: Сургалтын төлбөр 350,000₮-ийг 5000123072 дансанд шилжүүлнэ үү. Утас 99118822."
        ext = normalize_and_extract(raw_sms)
        ml = pipe.ml.predict_one(raw_sms, ext=ext)
        reg = pipe.registry.check(raw_sms, ext=ext)
        disp = build_registry_display(raw_sms, ext, reg, pipe.registry)
        sigs = extract_rule_signals(raw_sms, ext)
        red = redact_sms_for_projector(raw_sms, ext=ext)

        with patch.dict(os.environ, env_mock):
            out = pipe.tier2.explain_for_citizen(
                raw_text=raw_sms,
                redacted_text=red,
                ml_label=ml.predicted_label,
                rule_signals=sigs,
                reg_verdict=reg,
                reg_display=disp,
                ext=ext,
                routing_to_tier2=True,
            )

        # 1. Гадагш илгээсэн LLM payload дотор бүтэн PII болон tail4 ороогүй
        assert len(captured_requests) == 1
        sent_body = captured_requests[0]["body"]
        for leaked in ("5000123072", "3072", "99118822", "8822"):
            assert leaked not in sent_body, f"Outbound LLM payload leaked {leaked!r}: {sent_body}"
        assert "<sms_data>" in sent_body

        # 2. MISMATCH үед LLM-ийн буруу headline, explanation, nokia_short_mn бүгд guardrail-аар дарагдана
        assert out["citizen_level"] == "danger"
        assert "bad-link.xyz" not in out["citizen_explanation_mn"]
        assert "bad-link.xyz" not in out["nokia_short_mn"]
        assert "АЮУЛГҮЙ" not in out["nokia_short_mn"]
        assert "СЭРЭМЖЛҮҮЛЭГ" in out["nokia_short_mn"]

        # 3. Circuit Breaker: 3 дараалсан 503 алдааны дараа 4-р дуудалт сүлжээ рүү огт хандахгүй
        captured_requests.clear()
        mode["behavior"] = "fail_503"
        _LLM_CIRCUIT_BREAKER.reset()
        with patch.dict(os.environ, env_mock):
            for _ in range(3):
                r_err = pipe.tier2.explain_for_citizen(
                    raw_text=raw_sms,
                    redacted_text=red,
                    ml_label=ml.predicted_label,
                    rule_signals=sigs,
                    reg_verdict=reg,
                    reg_display=disp,
                    ext=ext,
                    routing_to_tier2=True,
                )
                assert r_err["status"] == "error"
            assert len(captured_requests) == 3

            t0 = time.perf_counter()
            r_cb = pipe.tier2.explain_for_citizen(
                raw_text=raw_sms,
                redacted_text=red,
                ml_label=ml.predicted_label,
                rule_signals=sigs,
                reg_verdict=reg,
                reg_display=disp,
                ext=ext,
                routing_to_tier2=True,
            )
            cb_ms = (time.perf_counter() - t0) * 1000.0
            assert r_cb["status"] == "error" and r_cb["citizen_level"] == "danger"
            assert len(captured_requests) == 3, "Circuit breaker did not short-circuit 4th LLM call"
            assert cb_ms < 50.0, f"Circuit breaker fallback too slow: {cb_ms:.1f}ms"
    finally:
        _LLM_CIRCUIT_BREAKER.reset()
        server.shutdown()
        server.server_close()

    # 4. Gemini дуудалт ?key= query string биш x-goog-api-key header ашигладаг болохыг шалгана
    seen_req = {}

    def _fake_urlopen(req, timeout=5.0):
        seen_req["url"] = req.full_url
        seen_req["headers"] = {k.lower(): v for k, v in req.header_items()}
        raise TimeoutError("mocked_timeout")

    _LLM_CIRCUIT_BREAKER.reset()
    insp = Tier2LLMInspector()
    with patch.dict(
        os.environ,
        {
            "SAFESMS_DISABLE_DOTENV": "1",
            "GEMINI_API_KEY": "fake_gem_key_xyz",
            "SAFESMS_GEMINI_MODEL": "gemini-3.5-flash-lite",
            "SAFESMS_LLM_API_URL": "",
            "OLLAMA_URL": "",
            "OPENAI_API_KEY": "",
        },
    ), patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        insp._try_live_llm("sys", "usr")
    _LLM_CIRCUIT_BREAKER.reset()
    assert "key=" not in seen_req.get("url", ""), f"Gemini API key leaked in URL: {seen_req.get('url')}"
    assert seen_req.get("headers", {}).get("x-goog-api-key") == "fake_gem_key_xyz"

    # 5. ASGI security headers болон /api/simulate-sms HTTP хариу PII масклалт шалгах
    async def _check_asgi_headers_and_simulate():
        async def _call_asgi(method: str, path: str, body: bytes = b"", headers=None):
            raw_hdrs = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": method,
                "scheme": "http",
                "path": path,
                "raw_path": path.encode("utf-8"),
                "query_string": b"",
                "headers": raw_hdrs,
                "client": ("127.0.0.1", 50001),
                "server": ("127.0.0.1", 8000),
            }
            sent_body = False
            msgs = []

            async def recv():
                nonlocal sent_body
                if not sent_body:
                    sent_body = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.disconnect"}

            async def send(msg):
                msgs.append(msg)

            await app_mod.app(scope, recv, send)
            status = msgs[0]["status"]
            resp_hdrs = {k.decode().lower(): v.decode() for k, v in msgs[0]["headers"]}
            resp_body = b"".join(m.get("body", b"") for m in msgs if m["type"] == "http.response.body")
            return status, resp_hdrs, resp_body

        st, hdrs, _ = await _call_asgi("GET", "/api/health")
        assert st == 200
        assert "script-src 'self'" in hdrs.get("content-security-policy", "")
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("x-frame-options") == "DENY"
        assert hdrs.get("referrer-policy") == "no-referrer"

        sim_payload = json.dumps({
            "text": "МУИС: Төлбөр 350,000₮-ийг 5000123072 дансанд шилжүүлнэ үү. Утас 99118822, код 4829",
            "sender": "+976 9911-8822",
        }).encode("utf-8")
        with patch.dict(os.environ, {"SAFESMS_DISABLE_DOTENV": "1", "SAFESMS_ADMIN_TOKEN": ""}):
            st_sim, _, body_sim = await _call_asgi(
                "POST",
                "/api/simulate-sms",
                body=sim_payload,
                headers={"Content-Type": "application/json"},
            )
        assert st_sim == 200
        sim_txt = body_sim.decode("utf-8")
        for secret_val in ("5000123072", "99118822", "9911-8822", "4829"):
            assert secret_val not in sim_txt, f"/api/simulate-sms leaked raw PII {secret_val!r}"

    asyncio.run(_check_asgi_headers_and_simulate())

    print("PASS [4/4] LLM Outbound PII Redaction, x-goog-api-key Header, Nokia Guardrail, Circuit Breaker & ASGI Headers tests")


def main() -> None:
    test_qa_false_positives_and_edge_cases()
    test_privacy_pii_and_zero_retention()
    test_api_protocol_security()
    test_llm_guardrails_and_circuit_breaker()
    print("ALL SECURITY, PRIVACY & QA UNIT TESTS PASSED!")


if __name__ == "__main__":
    main()
