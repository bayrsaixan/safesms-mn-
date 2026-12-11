#!/usr/bin/env python3
"""
Verify.MN Rule webhook туршилтын туслах CLI:
https://verify.mn/docs/callback/ болон https://verify.mn/docs/rule/ стандартын дагуу
x-verify-signature: t=...,s=... толгой үүсгэж GET /api/verify/callback руу илгээнэ.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

UB_TZ = timezone(timedelta(hours=8))


def sign_verify_target(target_path_and_query: str, secret: str, ts: int | None = None) -> str:
    t_val = int(time.time()) if ts is None else int(ts)
    payload = f"{t_val}.{target_path_and_query}".encode("utf-8")
    sig_hex = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"t={t_val},s={sig_hex}"


def main() -> int:
    parser = argparse.ArgumentParser(description="SafeSMS-MN Verify.MN signed callback туршилтын илгээгч")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000", help="Серверийн хаяг")
    parser.add_argument("--endpoint", default="/api/verify/callback", help="Callback зам")
    parser.add_argument("--text", required=True, help="SMS зурвасын бүтэн текст (угтвартай байж болно)")
    parser.add_argument("--phone", default="99118822", help="Илгээгчийн дугаар")
    parser.add_argument("--rule-id", default="rule_safesms_demo", help="Verify.MN ruleId")
    parser.add_argument("--request-id", default="", help="requestId (хоосон бол автоматаар үүсгэнэ)")
    parser.add_argument("--secret", default=os.environ.get("VERIFY_CALLBACK_SECRET", ""), help="Callback secret")
    args = parser.parse_args()

    if not args.secret:
        print("АЛДАА: VERIFY_CALLBACK_SECRET орчны хувьсагч эсвэл --secret параметрийг өгнө үү.")
        return 1

    req_id = args.request_id.strip() or f"vrf_{uuid.uuid4().hex[:12]}"
    received_at = datetime.now(UB_TZ).strftime("%Y-%m-%d %H:%M:%S.000")
    params = [
        ("requestId", req_id),
        ("phone", args.phone),
        ("text", args.text),
        ("ruleId", args.rule_id),
        ("receivedAt", received_at),
    ]
    query_str = urllib.parse.urlencode(params)
    target = f"{args.endpoint}?{query_str}"
    sig_hdr = sign_verify_target(target, args.secret)
    full_url = args.base_url.rstrip("/") + target

    req = urllib.request.Request(full_url, headers={"x-verify-signature": sig_hdr}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            body = resp.read().decode("utf-8")
            print(f"HTTP {resp.status} · requestId={req_id} · {body}")
            return 0
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code} · {e.read().decode('utf-8', errors='replace')}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
