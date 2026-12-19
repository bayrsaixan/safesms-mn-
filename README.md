# SafeSMS-MN · Үүрэн Холбооны Операторын Түвшний Монгол SMS Залилангийн Хамгаалалт

**AI Academy Asia · Capstone Төсөл**

SafeSMS-MN нь иргэдээс **нэмэлт апп татах, вэб нээх, мессеж хуулж шалгах ямар ч үйлдэл шаардалгүйгээр (0 товшилт)** үүрэн холбооны операторын сүлжээний түвшинд Монгол хэлний (Кирилл, Латин галиг, холимог бичиг / Homoglyph) болон гадаад SMS урсгалыг шүүж, залилангийн оролдлогыг илрүүлэн хамгаалах туршилтын систем юм. Ухаалаг утас (**iPhone 17 Pro Max**) төдийгүй **товчлууртай энгийн утсанд (Nokia 3310 (2017))** ч ижил ажиллана.

---

## 1. Системийн Архитектур (2-Шатны Hybrid AI + Silent Pass)

1. **Шат 1 — Хурдан ML + Бүртгэлийн тулгалт (~0.4 ms, нийт SMS-ийн 100%):**
   - Сургасан 4-ангит ML загвар (`NORMAL`, `SAFE_NOTICE`, `PROMO_SPAM`, `SCAM_RISK`) нь Латин→Кирилл хөрвүүлэлт, Homoglyph цэвэрлэгээ (`5ООО → 5000`, `MU1S`), EN↔MN PMI концепц гүүрийн хамт ажиллана.
   - Бүртгэлийн тулгагч (`data/watchlist_registry.json`) нь зурвас доторх данс, **ISO 7064 MOD-97 IBAN**, албан домэйныг байгууллагын бүртгэлтэй бүтэн утгаар нь тулгаж, проектор дэлгэц дээр PII-г `••••` болгон далдална.
2. **Шат 2 — Live Gemini Шинжээч (~2–5% бодит урсгал, `gemini-3.5-flash-lite`):**
   - **Огт дуудахгүй (Алгасна · `0 ms`, `0₮`):** Илт энгийн яриа, жинхэнэ банкны OTP хамгаалах санамж (`NOTHING_TO_COMPARE`), мөн **бүртгэлээр баталгаажсан (`MATCHED`) аюулгүй албан зурвас** дээр Gemini дуудагдахгүй.
   - **Ажиллах үе:**
     - *(a) ML эргэлзсэн саарал бүс (`24% ≤ P(SCAM) < 56%` эсвэл OTP холимог контекст `≥ 14%`):* Хувь хүний энгийн гүйлгээ (`normal_p2p`) vs бүртгэлгүй байгууллагын дүр эсгэсэн залилан (`scam_coercion`)-г утгаар нь ялгана.
     - *(b) Залилан / Данс зөрсөн (`MISMATCH`) / Сэжигтэй линк / Prompt Injection:* Иргэнд ойлгомжтой 2–3 монгол өгүүлбэр + Nokia дэлгэцэнд багтах товч сэрэмжлүүлэг (`≤95` тэмдэгт) үүсгэнэ.
   - **Аюулгүй байдал ба Хурд:** Зөвхөн операторын сервер дээр ажиллана; нууцалсан текстийг `<sms_data>...</sms_data>` дотор илгээнэ, өгөгдлийн санд хадгалахгүй; API түр саатах үед локал баримтат нөөц тайлбараар тасралтгүй ажиллана.
3. **Silent Pass UX (Иргэний утсыг залхаахгүй):**
   - **Аюулгүй (`safe`) зурвас:** iPhone болон Nokia дэлгэц дотор ямар ч илүү ногоон хайрцаг үүсгэхгүй (энгийн SMS хэвээр харагдана); проекторын дэлгэцэд зөвхөн утасны доод талд жижиг `Silent Pass` тэмдэглэгээ гарна.
   - **Эрсдэлтэй (`danger` улаан / `caution` шар) зурвас:** Утасны дэлгэц дотор тодорхой анхааруулга шууд гарна.

---

## 2. Хэрэглэгчийн Интерфэйс ба Туршилтын Горимууд

- **Бодит SMS горим:** Verify.MN Webhook (`GET /api/verify/callback`) + SSE шууд урсгал (`GET /api/events`) ашиглан **Илгээгчийн SMS** (өмнөх зурвасын түүхтэй) → **SafeSMS шалгалт (ML, Бүртгэл, LLM)** → **Иргэний утсан дээрх харагдац** (iPhone / Nokia) бодит цагт шинэчлэгдэнэ.
- **Жишээ сорил горим:**
  - **4 бүлэгт 16 жишээний Dropdown:** Залилан ба дүр эсгэлт, Зар ба линк, Албан ёсны баталгаат SMS, Энгийн харилцаа ба P2P гэсэн 4 ангилалд хуваагдсан 16 жишээ.
  - **Гараар SMS шалгах талбар (`POST /api/samples/custom/run`):** Дурын Кирилл/Латин/холимог SMS бичиж шалгах stateless симулятор (өгөгдлийн сан болон `/api/logs`-т бичигдэхгүй).
- **Горим ба Харагдац:** **Цагаан / Хар горим** (`Light / Dark`), Сургалтын үзүүлэлт (`n=182`), Байгууллагын бүртгэл (`Watchlist`) болон Шалгалтын лог drawer.

---

## 3. Төслийн Бүтэц ба Хавтасны Зохион Байгуулалт

```text
safesms-mn/
├── app.py                        # FastAPI сервер (/api/verify/callback, /api/events, /api/samples, /api/samples/custom/run, /api/benchmarks, /api/watchlist, /api/logs)
├── requirements.txt              # fastapi, uvicorn, pydantic
├── .env.example                  # GEMINI_API_KEY, SAFESMS_GEMINI_MODEL, Verify.MN хувьсагчийн загвар
├── data/
│   ├── raw_mongguard/            # Эх MongGuard дата (Dataset_5971.csv, SMSSpamCollection, corpus_mn.csv)
│   ├── processed/                # Цэвэрлэсэн, leakage-гүй split-үүд (foreign_clean, mongguard_mn_clean, mn_train/val/test_locked, redteam, cleaning_audit.json)
│   └── watchlist_registry.json   # Баталгаажсан 12 байгууллага + MOD-97 IBAN, домэйн, дотоод дансны бүртгэл
├── src/
│   ├── schema.py                 # Pydantic өгөгдлийн гэрээ (NORMAL, SAFE_NOTICE, PROMO_SPAM, SCAM_RISK)
│   ├── normalizer.py             # NFKC + Homoglyph засвар (5ООО->5000, MU1S), MOD-97 IBAN, [ACCOUNT]/[PHONE]/[URL]/[OTP] масклалт
│   ├── cross_lingual_bridge.py   # EN↔MN PMI концепц гүүр + Латин→Кирилл дуудлагын stem бууруулга + бүтцийн дохио
│   ├── sparse_ml.py              # Pure Python SparseTfidfVectorizer + Cost-Sensitive L2 Multinomial LogReg
│   ├── ml_classifier.py          # 3-шаттай сургалт + 5-Fold GroupKFold + OOF хос босго (τ_low=0.24 / τ_high=0.56) калибраци
│   ├── registry_checker.py       # Байгууллага-данс-домэйн тулгагч (хос контекст, atomic бичилт ба PII масклалт)
│   ├── llm_inspector.py          # Tier-2 Live Gemini + XML <sms_data> + PII redaction + Circuit Breaker + Guardrail
│   ├── projector_redactor.py     # Проектор ба LLM-д зориулсан PII масклалт, угтвар салгалт ба тулгалтын дүрслэл
│   └── pipeline.py               # Нэгдсэн 2-шатны операторын шүүлтүүр
├── scripts/
│   ├── build_clean_datasets.py   # MongGuard цэвэрлэгээ, сэргээлт ба StratifiedGroupSplit үүсгэгч
│   ├── anonymize_team_sms.py     # Бодит SMS CSV-ийг PII нууцалж санд нэмэх CLI
│   ├── send_signed_verify_callback.py  # Verify.MN гарын үсэгтэй локал тест илгээгч
│   └── train_colab_e5.py         # Google Colab GPU дээр Multilingual-E5-Small сургах скрипт
├── eval/
│   ├── run_benchmark.py          # Бүх шатлал (M0..Шат 4) болон 25 Red-Team халдлагын нэгдсэн бенчмарк
│   └── benchmark_results.json    # Цоожлогдсон тест (n=182) ба халдлагын хэмжсэн үр дүн
├── tests/
│   ├── test_realworld_edge_cases.py  # Монгол SMS бодит 34 тохиолдлын нэгж тест (34/34)
│   └── test_live_projector.py        # Verify.MN бодит цагийн протокол, SSE ба 3 сорилын e2e тест (8/8)
├── models/                       # Сургагдсан Шат 1–3, Opt 1–4 JSON моделиуд ба training_progression.json
├── static/                       # Vanilla HTML + CSS + JS (iPhone 17 Pro Max, Nokia 3310 (2017), Light/Dark)
└── design/                       # Figma-д шууд импортлох 3 ширхэг вектор SVG артборд (1440×900)
```

---

## 4. Суулгах ба Ажиллуулах Заавар

### Алхам 1. Орчин бэлдэх ба Live Gemini API холбох

```bash
# Виртуал орчин үүсгэж хамаарлуудыг суулгах
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:     source .venv/bin/activate
pip install -r requirements.txt

# .env файл үүсгэж Google AI Studio (https://aistudio.google.com/apikey) түлхүүрээ бичнэ
cp .env.example .env
```

`.env` файл дотор:
```env
GEMINI_API_KEY=AIza...таны_түлхүүр
SAFESMS_GEMINI_MODEL=gemini-3.5-flash-lite
```
*(Санамж: `.env` нь `.gitignore`-д бүртгэгдсэн тул GitHub руу хэзээ ч илгээгдэхгүй.)*

### Алхам 2. Веб сервер ба Проекторын UI асаах

```bash
python -m uvicorn app:app --host 127.0.0.1 --port 18765
```
Дараа нь хөтөч дээр `http://127.0.0.1:18765/` хаягийг нээнэ (`Live AI идэвхтэй · Gemini (gemini-3.5-flash-lite)` тэмдэг харагдана).

### Алхам 3. Дата боловсруулах, Загвар сургах ба Тестүүд ажиллуулах

```bash
# 1. Өгөгдлийн санг цэвэрлэж, Data Leakage-гүй хуваах
python scripts/build_clean_datasets.py

# 2. 3-үе шаттай cross-lingual ML ба 4-алхамт GroupKFold оновчлолыг сургах
python src/ml_classifier.py

# 3. Бүх загварын шатлал, Per-script задлал ба 25 Red-Team халдлагыг хэмжих
python eval/run_benchmark.py

# 4. Автомат тестүүд (34/34 + 8/8)
python tests/test_realworld_edge_cases.py
python tests/test_live_projector.py
```

---

## 5. Хэмжсэн Үр Дүн (Locked Test `n=182` & Автомат Тестүүд)

- **Шат 4 (Бүрэн 2-шатны систем, `n=182`):** Accuracy **`97.8%`**, Macro-F1 **`97.7%`**, `SCAM_RISK` F1 **`100.0%`**, `SAFE_NOTICE` FPR **`0.0%`**, Red-Team хамгаалалт **`25/25`**
- **Бичгийн төрлөөр (`Opt4 ML` → `Шат 4 Бүрэн систем`, Macro-F1):**
  - Кирилл: `96.6%` → **`98.8%`**
  - Холимог / Homoglyph: `94.9%` → **`97.1%`**
  - Латин галиг: `91.0%` → **`96.6%`**
- **Автомат тестүүд:** `test_realworld_edge_cases.py` (**34/34 PASS**), `test_live_projector.py` (**8/8 PASS**)

---

## 6. MongGuard Өгөгдлийн Аудит ба Сайжруулалт

- **Гаднаас нэмж гадаад хэлний дата татах шаардлагагүй:** Эх санд UCI/SMS Spam нь `3×` давхардсан, харин `Dataset_5971` дээрх Mishra-Soni `smishing` шошго давхцлаас болж хасагдсан байсныг `build_clean_datasets.py`-аар сэргээж **6,214 цэвэр гадаад мөр** гаргасан. Синтетик дата нэмбэл Leakage үүсэх эрсдэлтэй тул ашиглаагүй.
- **Монгол өгөгдөл (`5,783` мөр + `196` template бүлэг):** NLLB-200 орчуулгын гацсан давталт, эвдэрсэн мөрүүдийг цэвэрлэж; (1) Банкны OTP хамгаалах санамж (`SAFE_NOTICE`), (2) Байгууллагын нэр барьсан данс/хэтэвчний залилан, (3) Монгол Латин галиг + Homoglyph (`5ООО-12З4-56`, `MU1S`) ангиллуудыг бүрдүүлсэн.

---

## 7. Үүрэн Холбооны Операторт Санал Болгох Туршилтын Загвар

1. **Эхний үе — Shadow Mode (Саатал = 0 мс):** Хэрэглэгчийн зурвасыг огт хаахгүй, хүргэлтийг саатуулахгүйгээр операторын зөвшөөрсөн урсгал дээр ажиллуулж `1,000 хэвийн зурвас тутамд хэдэн буруу дохио өгч байгааг` хуучин түлхүүр үгийн шүүлтүүртэй зэрэгцүүлэн хэмжинэ.
2. **Олон улсын жишиг:** Австралийн **Telstra** (сэжигтэй линк + илгээлтийн хэв шинжийн пилот) болон Финландын **Traficom** (байгууллагын Sender ID баталгаажуулалт) жишгийг дотоодын үүрэн холбооны операторуудын сүлжээ хоорондын холболтын нөхцөлтэй уялдуулсан.
3. **Хамрах хүрээ:** Энгийн SMS урсгалд (SS7/SMPP) ажиллах тул ухаалаг утас болон энгийн товчлууртай утсыг ялгалгүй хамгаална.

---

## 8. Verify.MN Бодит SMS Проекторын Үзүүлэн

Илгээгч гар утаснаасаа Verify.MN тусгай дугаар руу угтвартай SMS илгээх үед проекторын дэлгэц дээр автоматаар харуулах үйл явдлын бүтэц:

- **Webhook зам:** `GET /api/verify/callback` (мөн `/sms/callback` alias) — `x-verify-signature: t=...,s=...` толгойг `<t>.<raw_path>?<raw_query>` (percent-encoding тайлахгүйгээр) `HMAC-SHA256`-аар 300 сек цонхонд баталгаажуулж, 3 секундээс бага хугацаанд `200 OK` буцаана (`requestId` давхардлыг шүүнэ).
- **Шууд үйл явдлын урсгал (SSE):** `GET /api/events` нь `sms_received` → `step_update (ml_done)` → `step_update (registry_done)` → `inspection_complete` үйл явдлуудыг `requestId`-аар тусгаарлан дамжуулна.

```bash
# Локал репетиц: Verify.MN гарын үсэгтэй callback илгээж шалгах
VERIFY_CALLBACK_SECRET="your_secret" python scripts/send_signed_verify_callback.py \
  --text "SFS:МУИС: Сургалтын төлбөр 350,000₮-ийг 5000123072 данс руу хөх дэвтэр" \
  --phone 99118822
```
