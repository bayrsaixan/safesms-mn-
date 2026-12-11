# SafeSMS-MN · Операторын Сүлжээний Түвшний Монгол SMS Залилангийн Хамгаалалт

**Asian AI Academy Capstone Төсөл (4 оюутны баг)**

SafeSMS-MN нь иргэдээс **нэмэлт апп татах, вэб нээх, мессеж хуулж шалгах ямар ч үйлдэл шаардалгүйгээр (0 товшилт)** үүрэн операторын сүлжээний түвшинд Монгол хэлний (Кирилл, Латин галиг, холимог бичиг / Homoglyph) болон гадаад SMS урсгалыг шүүж, залилангийн оролдлогыг илрүүлэн хамгаалах туршилтын систем юм. iPhone, Android төдийгүй **товчлууртай энгийн утсанд (Nokia 105)** ч ижил ажиллана.

---

## 1. Төслийн Бүтэц ба Хавтасны Зохион Байгуулалт

```text
safesms-mn/
├── app.py                        # FastAPI сервер (/api/simulate-sms, /api/presets, /api/benchmarks, /api/watchlist, /api/logs)
├── data/
│   ├── raw_mongguard/            # Эх MongGuard дата (Dataset_5971.csv, SMSSpamCollection, corpus_mn.csv)
│   ├── processed/                # Цэвэрлэсэн, leakage-гүй split-үүд (foreign_clean, mongguard_mn_clean, mn_train/val/test_locked, redteam)
│   └── watchlist_registry.json   # Баталгаажсан 10 байгууллага + MOD-97 IBAN, домэйн, дотоод дансны бүртгэл
├── src/
│   ├── schema.py                 # Pydantic өгөгдлийн гэрээ (NORMAL, SAFE_NOTICE, PROMO_SPAM, SCAM_RISK)
│   ├── normalizer.py             # NFKC + Homoglyph засвар (5ООО->5000, MU1S), MOD-97 IBAN, [ACCOUNT]/[PHONE]/[URL]/[OTP] масклалт
│   ├── cross_lingual_bridge.py   # EN↔MN PMI концепц гүүр + Латин→Кирилл дуудлагын stem бууруулга + бүтцийн дохио
│   ├── sparse_ml.py              # Pure Python 3.12 SparseTfidfVectorizer + Cost-Sensitive L2 Multinomial LogReg
│   ├── ml_classifier.py          # 3-шаттай сургалт + 5-Fold GroupKFold + OOF хос босго (τ_low/τ_high) калибраци
│   ├── registry_checker.py       # Байгууллага-данс-домэйн тулгагч (хос контекст: найзын 5000123456 vs МУИС 5000123456)
│   ├── llm_inspector.py          # Tier-2 <sms>...</sms> XML хамгаалалттай LLM шинжээч (Live API + Offline Semantic Fallback)
│   └── pipeline.py               # Нэгдсэн 2-шатны операторын шүүлтүүр (Non-blocking Shadow Mode: 0ms саатал)
├── scripts/
│   ├── build_clean_datasets.py   # MongGuard цэвэрлэгээ, сэргээлт ба StratifiedGroupSplit үүсгэгч
│   ├── anonymize_team_sms.py     # Багийн 4 гишүүний утасны бодит SMS-ийг PII нууцалж санд нэмэх CLI
│   └── train_colab_e5.py         # Google Colab / зөөврийн компьютер дээр Multilingual-E5-Small сургах скрипт
├── eval/
│   ├── run_benchmark.py          # Бүх шатлал (M0..Шат 4) болон 25 Red-Team халдлагын нэгдсэн бенчмарк
│   └── benchmark_results.json    # Цоожлогдсон тест ба халдлагын хэмжсэн үр дүн
├── models/                       # Сургагдсан Шат 1–3, Opt 1–4 JSON моделиуд ба training_progression.json
├── static/                       # Vanilla CSS + JS бүрэн веб интерфейс (Tab 1–3, Nokia 105 горим)
└── design/                       # Figma-д шууд импортлох 3 ширхэг вектор SVG артборд (1440×900)
```

---

## 2. Багийн 4 Оюутны Үүргийн Хуваарилалт

| Гишүүн | Хариуцах хэсэг | Гол файлууд ба хийх ажил |
| :--- | :--- | :--- |
| **Гишүүн 1** | Өгөгдлийн цэвэрлэгээ & Normalizer | `scripts/build_clean_datasets.py`, `scripts/anonymize_team_sms.py`, `src/normalizer.py` — 3x давхардсан UCI ба NLLB гацсан мөрүүдийг устгах, 4 оюутны утасны бодит SMS-ийг PII нууцалж нэмэх, Homoglyph/Латин галиг цэвэрлэх |
| **Гишүүн 2** | 3-Үе Шатт AI Загвар & Оновчлол | `src/cross_lingual_bridge.py`, `src/sparse_ml.py`, `src/ml_classifier.py`, `scripts/train_colab_e5.py` — Гадаад Zero-Shot → +Кирилл → +Латин & Char TF-IDF шатлал, 5-Fold GroupKFold ба `SAFE_NOTICE FPR ≤ 1%` босго калибраци |
| **Гишүүн 3** | Дансны Сан, XML LLM & Red-Team | `data/watchlist_registry.json`, `src/registry_checker.py`, `src/llm_inspector.py`, `eval/run_benchmark.py` — MOD-97 IBAN тулгалт, ижил дансны хос контекст, `<sms>` Prompt Injection хамгаалалт, 25 Red-Team халдлагын сорил |
| **Гишүүн 4** | FastAPI Backend, UI/UX, Figma & Пилот | `app.py`, `static/*`, `design/*.svg` — 0-товшилтын симулятор, iPhone/Nokia 105 дэлгэц, Shadow SOC лог, үүрэн операторт (Юнител/Мобиком) санал болгох туршилтын тайлан |

---

## 3. Ажиллуулах Заавар (Давтагдахуйц Командууд)

Бүх хөдөлгүүр Python 3.12 стандарт сан болон FastAPI/Uvicorn дээр шууд ажиллана:

```bash
# 1. Өгөгдлийн санг цэвэрлэж, Data Leakage-гүй хуваах
python3 scripts/build_clean_datasets.py

# 2. (Сонголт) Багийн гишүүний утасны бодит SMS CSV (text, label баганатай)-ийг PII нууцалж нэмэх
python3 scripts/anonymize_team_sms.py --input my_phone_sms.csv --out data/processed/team_real_sms.csv

# 3. 3-үе шаттай cross-lingual ML ба 4-алхамт GroupKFold оновчлолыг сургах
python3 src/ml_classifier.py

# 4. Бүх загварын шатлал, Per-script задлал, Latency ба 25 Red-Team халдлагыг хэмжих
python3 eval/run_benchmark.py

# 5. Туршилтын веб серверийг асаах
python3 -m uvicorn app:app --host 0.0.0.0 --port 8000
```

### Google Colab дээр Multilingual-E5-Small сургах (Нэмэлт)
Оюутнууд Colab GPU дээр `intfloat/multilingual-e5-small` + `CalibratedClassifierCV` сургах бол:
```bash
pip install sentence-transformers scikit-learn pandas numpy joblib
python3 scripts/train_colab_e5.py --data-dir data/processed --out-dir models/colab_e5
```

---

## 4. MongGuard Өгөгдлийн Санал ба Нэмэлт Дата Хэрэгтэй юу?

- **Гаднаас нэмж гадаад хэлний дата татах ШААРДЛАГАГҮЙ:** Бидний шалгалтаар танай Google Drive дахь эх санд UCI/SMS Spam нь `3×` давхардсан, харин `Dataset_5971` дээрх Mishra-Soni `smishing` шошго давхцлаас болж хасагдсан байсныг `build_clean_datasets.py`-аар сэргээж **6,214 цэвэр гадаад мөр** гаргасан. Интернет дэх Munoz & Islam (10,191 синтетик) датаг нэмэх нь ижил эхээс Leakage үүсгэх эрсдэлтэй тул татгалзсан.
- **Харин дотоодоос юу заавал устгаж, юу нэмэх ёстой байсан бэ?**
  - **Устгасан:** NLLB-200 орчуулгын гацсан давталтууд, кириллгүй эвдэрсэн мөрүүд, 2005 оны англи реклам (`PROMO_SPAM` руу зөв ангилсан), болон давхардсан мөрүүд.
  - **Нэмсэн Монгол 3 тулгуур:** (1) `SAFE_NOTICE` — банкны OTP хамгаалах санамж («хэнд ч бүү хэлээрэй»), (2) Байгууллагын нэр барьсан данс/хэтэвчний залилан, (3) Монгол Латин галиг + Homoglyph (`5ООО-12З4-56`, `MU1S`) + багийн утасны бодит SMS-ийг `anonymize_team_sms.py`-аар аюулгүйгээр бүртгэх боломж.

---

## 5. Үүрэн Операторт (Юнител / Мобиком) Тавих Пилотын Санал

1. **Эхний үе — Shadow Mode (Саатал = 0 мс):** Хэрэглэгчийн зурвасыг огт хаахгүй, хүргэлтийг саатуулахгүйгээр операторын зөвшөөрсөн жишээ/урсгал дээр ажиллуулж `1,000 хэвийн зурвас тутамд хэдэн буруу дохио өгч байгааг` хуучин түлхүүр үгийн дүрэмтэй зэрэгцүүлэн хэмжинэ.
2. **Олон улсын жишиг:** Австралийн **Telstra** (сэжигтэй линк + илгээлтийн хэв шинжийн пилот) болон Финландын **Traficom** (2026 оны 11-р сарын 2-ны байгууллагын Sender ID баталгаажуулалт) жишгийг Монголын **Юнител-Sinch** болон **Мобикомын 2026 оны сүлжээ хоорондын холболтын нөхцөлийн 4.8**-тай уялдуулсан.
3. **Хамрах хүрээ:** Зөвхөн энгийн SMS-д (SS7/SMPP урсгал) ажиллана; Messenger/WhatsApp/iMessage доторх чат тусдаа сувгаар дамждаг тул E-Mongolia ба банкны апп дахь баталгаажуулалттай уялдана.

---

## 6. Verify.MN Бодит SMS Проекторын Үзүүлэн (Шүүгчийн Туршилт)

Шүүгч гар утаснаасаа Verify.MN Rule дугаар руу угтвартай SMS илгээх үед проекторын дэлгэц дээр автоматаар харуулах үйл явдлын бүтэц:

- **Webhook зам:** `GET /api/verify/callback` (мөн `/sms/callback` alias) — `x-verify-signature: t=...,s=...` толгойг `<t>.<raw_path>?<raw_query>` (percent-encoding тайлахгүйгээр) `HMAC-SHA256`-аар 300 сек цонхонд баталгаажуулж, 3 секундээс бага хугацаанд `200 OK` буцаана (`requestId` давхардлыг шүүнэ).
- **Шууд үйл явдлын урсгал (SSE):** `GET /api/events` нь `sms_received` → `step_update (ml_done)` → `step_update (registry_done)` → `inspection_complete` үйл явдлуудыг тус бүр бодитоор дуусах бүрд нь `requestId`-аар хатуу холбон дамжуулна.
- **Серверийн орчны хувьсагчууд (кодонд хэзээ ч хадгалахгүй):**
  - `VERIFY_CALLBACK_SECRET` (болон нууц эргүүлэх үеийн `VERIFY_CALLBACK_SECRET_PREV`)
  - `VERIFY_SHORT_CODE` (`144773` эсвэл `144070`), `VERIFY_RULE_PREFIX` (Verify.MN олгосон 3 үсэгтэй угтвар)
  - Сонголттой Live LLM: `GEMINI_API_KEY` (эсвэл `GOOGLE_API_KEY`), эсвэл OpenAI-нийцтэй `SAFESMS_LLM_API_URL` / `OLLAMA_URL` + `SAFESMS_LLM_API_KEY`

```bash
# Хүлээн авах туршилт А, Б, В болон 3 жишээ сорилын бүрэн шалгалт
python3 tests/test_live_projector.py

# Дотоод репетиц: Verify.MN гарын үсэгтэй callback илгээж шалгах
VERIFY_CALLBACK_SECRET="your_secret" python3 scripts/send_signed_verify_callback.py \
  --text "SFS:МУИС: Сургалтын төлбөр 350,000₮-ийг 5000123072 данс руу хөх дэвтэр" \
  --phone 99118822
```

