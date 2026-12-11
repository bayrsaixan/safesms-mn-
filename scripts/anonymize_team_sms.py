#!/usr/bin/env python3
"""
Багийн 4 гишүүн өөрсдийн утаснаас экспортлосон бодит SMS мессежийг
хувийн мэдээллийг (утас, данс, код, мөнгөн дүн, холбоос) нь нууцлан
аюулгүйгээр сургалт эсвэл тестийн санд нэмэх хэрэгсэл.

Ашиглах заавар:
  python3 scripts/anonymize_team_sms.py --input my_phone_sms.csv --out data/processed/team_real_sms.csv
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.normalizer import normalize_and_extract

VALID_LABELS = {"NORMAL", "SAFE_NOTICE", "PROMO_SPAM", "SCAM_RISK"}


def anonymize_csv(input_path: Path, out_path: Path) -> int:
    rows_out = []
    with open(input_path, encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for idx, row in enumerate(reader):
            raw_text = (row.get("text") or row.get("TEXT") or row.get("body") or "").strip()
            if not raw_text:
                continue
            label = (row.get("label") or row.get("LABEL") or "NORMAL").strip().upper()
            if label not in VALID_LABELS:
                raise ValueError(f"Мөр {idx + 1}: буруу шошго '{label}'. Зөвшөөрөгдөх: {sorted(VALID_LABELS)}")
            script = (row.get("script") or "cyrillic").strip().lower()
            ext = normalize_and_extract(raw_text)
            # Эх дугаар болон текстийг дискэнд түүхийгээр хадгалахгүй; зөвхөн давхардал шалгах hash болон маскласан текст хадгална!
            anon_hash = hashlib.sha256(ext.masked_text.lower().encode("utf-8")).hexdigest()[:12]
            rows_out.append({
                "id": f"team_{anon_hash}",
                "template_id": row.get("template_id") or f"team_tpl_{anon_hash}",
                "label": label,
                "script": script,
                "text": ext.masked_text,
                "normalized_text": ext.masked_text,
                "masked_text": ext.masked_text,
            })

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["id", "template_id", "label", "script", "text", "normalized_text", "masked_text"],
        )
        writer.writeheader()
        writer.writerows(rows_out)
    return len(rows_out)


def main():
    parser = argparse.ArgumentParser(description="Багийн утасны бодит SMS-ийг PII нууцалж экспортлох")
    parser.add_argument("--input", required=True, type=Path, help="Утаснаас экспортлосон CSV (text, label баганатай)")
    parser.add_argument("--out", default=PROJECT_ROOT / "data/processed/team_real_sms.csv", type=Path)
    args = parser.parse_args()
    count = anonymize_csv(args.input, args.out)
    print(f"Амжилттай: {count} ширхэг SMS-ийн хувийн мэдээллийг нууцалж '{args.out}' файлд хадгаллаа.")


if __name__ == "__main__":
    main()
