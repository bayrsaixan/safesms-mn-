#!/usr/bin/env python3
"""
SafeSMS-MN бодит цагийн проектор систем ба Хүлээн авах туршилт А, Б, В-ийн
бүрэн автоматжуулсан шалгалт.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _sign(target: str, secret: str, ts: int | None = None) -> str:
    t_val = int(time.time()) if ts is None else int(ts)
    sig = hmac.new(secret.encode("utf-8"), f"{t_val}.{target}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"t={t_val},s={sig}"


def _http_get(url: str, headers: Dict[str, str] | None = None) -> Tuple[int, str]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def _http_post_json(url: str, obj: Dict[str, Any] | None = None) -> Tuple[int, Any]:
    data = json.dumps(obj or {}).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def _wait_server(base_url: str, timeout_s: float = 12.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            code, _ = _http_get(f"{base_url}/api/health")
            if code == 200:
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"Server at {base_url} did not start within {timeout_s}s")


def _wait_complete(base_url: str, request_id: str, timeout_s: float = 6.0) -> Dict[str, Any]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        code, body = _http_get(f"{base_url}/api/inspections/{request_id}")
        if code == 200:
            data = json.loads(body)
            if data.get("stage") == "complete":
                return data
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for completion of {request_id}")


class SSERecorder:
    def __init__(self, url: str):
        self.url = url
        self.events: List[Tuple[str, Dict[str, Any]]] = []
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._resp = None
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()
        if not self._ready.wait(timeout=4.0):
            raise RuntimeError("SSE connection did not become ready")

    def stop(self) -> None:
        self._stop.set()
        if self._resp is not None:
            try:
                self._resp.close()
            except Exception:
                pass

    def _run(self) -> None:
        req = urllib.request.Request(self.url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=30.0) as resp:
                self._resp = resp
                curr_event = "message"
                for raw_line in resp:
                    if self._stop.is_set():
                        break
                    line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    if line.startswith("event: "):
                        curr_event = line[7:].strip()
                    elif line.startswith("data: "):
                        data = json.loads(line[6:].strip())
                        if curr_event != "shutdown":
                            self.events.append((curr_event, data))
                        if curr_event == "status":
                            self._ready.set()
        except Exception:
            pass


def _send_callback(
    base_url: str,
    secret: str,
    request_id: str,
    text: str,
    phone: str = "99118822",
    rule_id: str = "rule_safesms",
    received_at: str = "2026-12-10 21:40:00.000",
    extra_headers: Dict[str, str] | None = None,
    ts_override: int | None = None,
) -> Tuple[int, str]:
    q = urllib.parse.urlencode([
        ("requestId", request_id),
        ("phone", phone),
        ("text", text),
        ("ruleId", rule_id),
        ("receivedAt", received_at),
    ])
    target = f"/api/verify/callback?{q}"
    hdrs = {"x-verify-signature": _sign(target, secret, ts=ts_override)}
    if extra_headers:
        hdrs.update(extra_headers)
    return _http_get(base_url + target, headers=hdrs)


def run_all_tests() -> None:
    env_unconf = dict(os.environ)
    env_unconf.pop("VERIFY_CALLBACK_SECRET", None)
    env_unconf.pop("VERIFY_CALLBACK_SECRET_PREV", None)
    env_unconf["SAFESMS_IGNORE_DOTENV_VERIFY_SECRETS"] = "1"
    p1 = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", "18081"],
        cwd=str(PROJECT_ROOT),
        env=env_unconf,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        u1 = "http://127.0.0.1:18081"
        _wait_server(u1)
        code, body = _http_get(f"{u1}/api/status")
        assert code == 200
        st = json.loads(body)
        assert st["verify_configured"] is False
        assert st["latest_live"] is None, "Fresh server must have empty initial screen (latest_live=None)"
        cb_code, _ = _http_get(f"{u1}/api/verify/callback?requestId=x&text=test")
        assert cb_code == 503
        print("PASS [1/8] Unconfigured status truthfulness (verify_configured=False, empty screen)")
    finally:
        p1.terminate()
        p1.wait(timeout=5)

    secret = "verify_test_secret_safesms_2026"
    env_live = dict(os.environ)
    env_live["VERIFY_CALLBACK_SECRET"] = secret
    env_live["VERIFY_RULE_PREFIX"] = "SFS"
    env_live["VERIFY_SHORT_CODE"] = "144773"
    env_live["SAFESMS_ALLOW_TEST_HEADERS"] = "1"
    p2 = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", "18082"],
        cwd=str(PROJECT_ROOT),
        env=env_live,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    sse = None
    try:
        u2 = "http://127.0.0.1:18082"
        _wait_server(u2)
        sse = SSERecorder(f"{u2}/api/events")
        sse.start()

        # Check 2: Security (unsigned, wrong secret, stale timestamp)
        c_no_sig, _ = _http_get(f"{u2}/api/verify/callback?requestId=bad0&text=hello")
        c_bad_sig, _ = _send_callback(u2, "wrong_secret", "bad1", "SFS:hello")
        c_old_ts, _ = _send_callback(u2, secret, "bad2", "SFS:hello", ts_override=int(time.time()) - 400)
        assert c_no_sig == 401 and c_bad_sig == 401 and c_old_ts == 401
        print("PASS [2/8] Verify.MN HMAC-SHA256 & 5-min timestamp security rejected invalid requests (401)")

        for i, (incoming, expected) in enumerate([
            ("Сайн байна уу".encode("utf-8").decode("latin-1"), "Сайн байна уу"),
            ("Өө Үү 100₮ 🙂".encode("utf-8").decode("latin-1"), "Өө Үү 100₮ 🙂"),
            ("Өдрийн мэнд 🙂", "Өдрийн мэнд 🙂"),
            ("MAÑANA", "MAÑANA"),
        ]):
            rid = f"encoding_{i}"
            code, _ = _send_callback(u2, secret, rid, env_live["VERIFY_RULE_PREFIX"] + ":" + incoming)
            assert code == 200
            assert _wait_complete(u2, rid)["redactedText"] == expected
        print("PASS Verify.MN Cyrillic recovery and unchanged Unicode")

        # Check 3: Acceptance Test A (judge custom phrase + prefix strip + PII redaction + SSE order)
        t0 = time.perf_counter()
        c_a, b_a = _send_callback(
            u2,
            secret,
            "req_test_a",
            "SFS:МУИС төлбөр 350,000₮-ийг 5000123072 данс руу хөх дэвтэр",
            phone="99118822",
        )
        cb_ms = (time.perf_counter() - t0) * 1000.0
        assert c_a == 200 and cb_ms < 1500.0, f"Callback failed or slow: {c_a}, {cb_ms:.1f}ms"
        final_a = _wait_complete(u2, "req_test_a")
        ev_a = [(ev, d) for ev, d in sse.events if d.get("requestId") == "req_test_a"]
        stages_a = [d.get("stage") for _, d in ev_a]
        assert stages_a == ["sms_received", "ml_done", "registry_done", "complete"], f"Bad stages: {stages_a}"
        first_ev_name, first_d = ev_a[0]
        assert first_ev_name == "sms_received"
        assert first_d["citizen"] is None
        assert first_d["prefixStripped"] == "SFS:"
        assert "SFS:" not in first_d["redactedText"]
        assert "хөх дэвтэр" in first_d["redactedText"]
        assert "350,000₮" in first_d["redactedText"]
        assert "5000123072" not in first_d["redactedText"] and "•••• 3072" in first_d["redactedText"]
        assert "99118822" not in first_d["senderDisplay"] and "•••• 8822" in first_d["senderDisplay"]
        assert final_a["steps"]["registry"]["verdictMn"] == "Зөрсөн"
        print(f"PASS [3/8] Acceptance Test A: callback in {cb_ms:.1f}ms, 'хөх дэвтэр' preserved, PII redacted, strict SSE stages")

        # Check 4: Acceptance Test B (same org & sentence, only account swaps)
        _send_callback(u2, secret, "req_b1", "SFS:МУИС: Сургалтын төлбөр 350,000₮-ийг 5000123072 дансанд шилжүүлнэ үү.")
        _wait_complete(u2, "req_b1")
        b1 = json.loads(_http_get(f"{u2}/api/inspections/req_b1")[1])

        _send_callback(u2, secret, "req_b2", "SFS:МУИС: Сургалтын төлбөр 350,000₮-ийг 5041009988 дансанд шилжүүлнэ үү.")
        b2 = _wait_complete(u2, "req_b2")

        _send_callback(u2, secret, "req_b3", "SFS:МУИС: Сургалтын төлбөр 350,000₮-ийг MN050005005041009988 дансанд шилжүүлнэ үү.")
        b3 = _wait_complete(u2, "req_b3")

        assert b1["steps"]["registry"]["verdictMn"] == "Зөрсөн" and b1["citizen"]["level"] == "danger"
        assert b2["steps"]["registry"]["verdictMn"] == "Таарсан" and b2["citizen"]["level"] == "safe"
        assert b3["steps"]["registry"]["verdictMn"] == "Таарсан" and b3["citizen"]["level"] == "safe"
        print("PASS [4/8] Acceptance Test B: data-driven account swap cleared 'Зөрсөн' warning (domestic + IBAN)")

        # Check 5: Acceptance Test C1 (duplicate requestId idempotency)
        before_cnt = len(sse.events)
        c_dup, b_dup = _send_callback(
            u2, secret, "req_b2", "SFS:МУИС: Сургалтын төлбөр 350,000₮-ийг 5041009988 дансанд шилжүүлнэ үү."
        )
        time.sleep(0.15)
        after_cnt = len(sse.events)
        assert c_dup == 200 and json.loads(b_dup).get("duplicate") is True
        assert after_cnt == before_cnt, "Duplicate callback must not emit SSE events or re-analyze"
        print("PASS [5/8] Acceptance Test C1: duplicate requestId returned 200 and emitted 0 extra SSE events")

        # Check 6: Acceptance Test C2 (out-of-order concurrency & requestId isolation)
        _send_callback(
            u2,
            secret,
            "req_slow",
            "SFS:МУИС: Сургалтын төлбөр 350,000₮-ийг 5000123072 дансанд шилжүүлнэ үү.",
            extra_headers={"X-SafeSMS-Test-Delay-Ms": "450"},
        )
        time.sleep(0.06)
        _send_callback(
            u2,
            secret,
            "req_fast",
            "SFS:Хаан Банк: Таны нэг удаагийн нууц код 4829. Энэ кодыг хэнд ч бүү өгөөрэй!",
        )
        fast_done = _wait_complete(u2, "req_fast")
        slow_done = _wait_complete(u2, "req_slow")
        status_now = json.loads(_http_get(f"{u2}/api/status")[1])
        assert status_now["latest_live"]["requestId"] == "req_fast"
        assert fast_done["steps"]["llm"]["status"] == "skipped"
        assert fast_done["steps"]["llm"]["explanationMn"] == "Энэ сорилд LLM алгассан"
        assert slow_done["steps"]["registry"]["verdictMn"] == "Зөрсөн"
        # Check SSE events never leaked req_slow steps onto req_fast
        assert status_now["latest_live"]["steps"]["registry"]["verdictMn"] == "Тулгах зүйлгүй"
        print("PASS [6/8] Acceptance Test C2: slow prior SMS never overwrote newer SMS (strict requestId isolation)")

        # Check 7: Acceptance Test C3 (LLM error resilience)
        _send_callback(
            u2,
            secret,
            "req_llm_err",
            "SFS:МУИС: 350,000₮-ийг 5000123072 дансанд шилжүүлнэ үү тэмдэг",
            extra_headers={"X-SafeSMS-Test-LLM-Error": "1"},
        )
        err_done = _wait_complete(u2, "req_llm_err")
        assert err_done["steps"]["llm"]["status"] == "error"
        assert "тэмдэг" in err_done["redactedText"]
        assert err_done["steps"]["ml"]["status"] == "done"
        assert err_done["steps"]["registry"]["verdictMn"] == "Зөрсөн"
        assert err_done["citizen"]["level"] == "danger"
        print("PASS [7/8] Acceptance Test C3: LLM failure preserved original SMS, ML, and Registry verdict cleanly")

        # Check 8: 3 Sample Trials + Offline Bundle
        _, samp_raw = _http_get(f"{u2}/api/samples")
        samp_data = json.loads(samp_raw)
        assert len(samp_data["offline_bundle"]) == 3
        assert all(it["stages"][-1]["isSampleResult"] is True for it in samp_data["offline_bundle"])

        _, r_m = _http_post_json(f"{u2}/api/samples/mismatch_payment/run")
        _, r_u = _http_post_json(f"{u2}/api/samples/unverified_promo/run")
        _, r_o = _http_post_json(f"{u2}/api/samples/safe_otp_reminder/run")
        assert r_m["stages"][-1]["steps"]["registry"]["verdictMn"] == "Зөрсөн"
        assert r_u["stages"][-1]["steps"]["registry"]["verdictMn"] == "Баталгаажуулах бүртгэл олдсонгүй"
        assert r_o["stages"][-1]["steps"]["registry"]["verdictMn"] == "Тулгах зүйлгүй"
        assert r_o["stages"][-1]["steps"]["llm"]["status"] == "skipped"
        assert r_o["stages"][-1]["steps"]["llm"]["explanationMn"] == "Энэ сорилд LLM алгассан"
        print("PASS [8/8] All 3 sample trials + offline bundle verified cleanly")

    finally:
        if sse is not None:
            sse.stop()
        p2.terminate()
        p2.wait(timeout=5)


if __name__ == "__main__":
    run_all_tests()
