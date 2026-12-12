(function () {
  "use strict";

  function esc(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatRedactedHtml(text) {
    const safe = esc(text || "");
    return safe.replace(/(••••(?:\s+\d{4})?)/g, '<span class="masked-token">$1</span>');
  }

  const BAR_COLORS = {
    SCAM_RISK: "var(--accent)",
    SAFE_NOTICE: "var(--safe)",
    PROMO_SPAM: "var(--warn)",
    NORMAL: "var(--blue)",
  };

  const SHORT_CLASS_LABEL = {
    SCAM_RISK: "Залилан",
    SAFE_NOTICE: "Санамж",
    PROMO_SPAM: "Зар",
    NORMAL: "Хэвийн",
  };

  const STAGE_NAMES_MN = {
    M0_old_keyword: "M0 · Хуучин түлхүүр үг",
    Stage1_foreign_zero_shot: "Шат 1 · Гадаад Zero-Shot (EN→MN)",
    Stage2_mn_cyrillic: "Шат 2 · +Монгол Кирилл",
    Opt1_stage3_latin_char_default: "Шат 3 / Opt 1 · +Латин & Char TF-IDF",
    Opt2_cost_sensitive: "Opt 2 · Зардал-Мэдрэмтгий Ангийн Жин",
    Opt3_groupkfold_tuned: "Opt 3 · 5-Fold GroupKFold",
    Opt4_oof_calibrated_v2: "Opt 4 · OOF Хос Босго + Hard-Neg v2",
    M15_ml_plus_watchlist: "M1.5 · Tier-1 ML + Дансны Бүртгэл",
    Stage4_full_safesms_2tier: "Шат 4 · Бүрэн SafeSMS-MN (2-Шат)",
  };

  const state = {
    theme: "light", // 'light' | 'dark'
    mode: "live", // 'live' | 'sample'
    device: "iphone", // 'iphone' | 'nokia'
    verifyConfigured: false,
    shortCode: "144773",
    rulePrefix: "",
    llmConfigured: false,
    llmProvider: "Тохируулаагүй",
    sseConnected: false,
    sseError: false,
    liveSession: null,
    sampleSession: null,
    sampleBundles: {},
    sampleCatalog: {},
    selectedSampleId: null,
    sampleRunToken: 0,
    historyById: {},
    lastRenderedSmsId: null,
    liveHistory: [],
    sampleHistory: [],
  };

  function pushToHistory(list, prevSession, dedupBySampleId) {
    if (!prevSession || !prevSession.requestId) return list;
    const filtered = list.filter((item) => {
      if (item.requestId === prevSession.requestId) return false;
      if (dedupBySampleId && prevSession.sampleId && item.sampleId === prevSession.sampleId) return false;
      return true;
    });
    return [prevSession, ...filtered].slice(0, 3);
  }

  function getActiveSession() {
    return state.mode === "live" ? state.liveSession : state.sampleSession;
  }

  // ===========================
  // CONNECTION BADGE & SUBBAR
  // ===========================
  function updateConnectionBadge() {
    const badge = document.getElementById("connection-badge");
    const textEl = document.getElementById("connection-text");
    const summaryEl = document.getElementById("live-config-summary");
    const sampleBadgeEl = document.getElementById("sample-offline-badge");

    if (sampleBadgeEl) {
      sampleBadgeEl.textContent = state.llmConfigured
        ? `Live AI идэвхтэй · ${state.llmProvider}`
        : "Жишээ үр дүн · Офлайн бэлэн";
    }

    if (state.mode === "sample") {
      badge.className = "conn-badge conn-sample";
      textEl.textContent = state.llmConfigured ? "Жишээ · Gemini AI" : "Жишээ · Офлайн";
      badge.title = state.llmConfigured
        ? "Жишээ сорил · " + state.llmProvider
        : "Жишээ сорил · Офлайн бэлэн";
      return;
    }

    badge.title = "";

    if (state.sseError && !state.sseConnected) {
      badge.className = "conn-badge conn-err";
      textEl.textContent = "Холболт тасарсан";
      summaryEl.textContent = "Холболт тасарсан: Серверийн шууд үйл явдлын урсгалтай (SSE) холбогдож чадсангүй.";
      return;
    }

    if (!state.verifyConfigured) {
      badge.className = "conn-badge conn-warn";
      textEl.textContent = "Холболт тохируулаагүй";
      const aiSuffix = state.llmConfigured ? ` (Tier-2 AI: ${state.llmProvider} бэлэн)` : "";
      summaryEl.textContent =
        "Холболт тохируулаагүй: Verify.MN callback тохиргоо сервер дээр байхгүй тул бодит SMS ирэх хүртэл дэлгэц цэвэр хүлээнэ." +
        aiSuffix;
      return;
    }

    const active = state.liveSession;
    if (active && active.stage !== "complete") {
      badge.className = "conn-badge conn-ok";
      textEl.textContent = "Бодит SMS · Шалгаж байна";
    } else {
      badge.className = "conn-badge conn-ok";
      textEl.textContent = "Бодит SMS хүлээж байна";
    }

    const prefLabel = state.rulePrefix ? `${state.rulePrefix}:` : "3-үсэгтэй угтвар";
    const llmLabel = state.llmConfigured ? state.llmProvider : "LLM нөөц тайлбар";
    summaryEl.textContent = `Verify.MN Rule холбогдсон · Тусгай дугаар: ${state.shortCode} · Угтвар: ${prefLabel} · ${llmLabel}`;
  }

  // ===========================
  // SIGNAL LINE & SINGLE ORB
  // ===========================
  function updateSignalRail(session) {
    const rail = document.getElementById("pipeline-rail");
    const prog = document.getElementById("rail-progress");
    const orb = document.getElementById("pipeline-orb");
    const nodes = rail.querySelectorAll(".rail-node");

    if (!session) {
      rail.setAttribute("data-stage", "idle");
      prog.style.width = "0%";
      orb.style.left = "0%";
      nodes.forEach((n) => n.classList.remove("done"));
      return;
    }

    let pct = 12.5;
    let doneUpTo = 0;
    let stageAttr = session.stage || "sms_received";

    if (session.stage === "ml_done") {
      pct = 37.5;
      doneUpTo = 1;
    } else if (session.stage === "registry_done") {
      pct = 62.5;
      doneUpTo = 2;
    } else if (session.stage === "complete") {
      pct = 87.5;
      doneUpTo = 3;
      const lvl = (session.citizen && session.citizen.level) || "safe";
      stageAttr = `complete-${lvl}`;
    }

    rail.setAttribute("data-stage", stageAttr);
    prog.style.width = `${pct}%`;
    orb.style.left = `${pct}%`;
    nodes.forEach((n, idx) => {
      if (idx <= doneUpTo) n.classList.add("done");
      else n.classList.remove("done");
    });
  }

  // ===========================
  // RENDER LEFT COLUMN
  // ===========================
  function renderLeftColumn(session) {
    const waitBox = document.getElementById("judge-waiting-state");
    const activeBox = document.getElementById("judge-active-state");
    const timeBadge = document.getElementById("judge-time-badge");
    const reqBadge = document.getElementById("active-request-badge");
    const waitTitle = document.getElementById("judge-waiting-title");
    const waitDesc = document.getElementById("judge-waiting-desc");

    if (!session) {
      state.lastRenderedSmsId = null;
      waitBox.style.display = "flex";
      activeBox.style.display = "none";
      timeBadge.style.display = "none";
      reqBadge.style.display = "none";
      if (state.mode === "live") {
        waitTitle.textContent = "Шинэ SMS хүлээж байна";
        waitDesc.textContent =
          "Гар утаснаас Verify.MN тусгай дугаар руу угтвартай SMS илгээгдэж сервер баталгаажуулахад энд автоматаар гарна.";
      } else {
        waitTitle.textContent = "Дээрх 16 жишээ сорилоос сонгох эсвэл SMS бичнэ үү";
        waitDesc.textContent = "Жишээ горимд данс зөрүү, баталгаажаагүй линк, эсвэл энгийн санамжийг интернетгүй ч шалгаж болно.";
      }
      return;
    }

    waitBox.style.display = "none";
    activeBox.style.display = "flex";
    timeBadge.style.display = "none";

    reqBadge.style.display = "inline-block";
    reqBadge.textContent = `requestId: ${session.requestId}`;

    document.getElementById("judge-sender").textContent = session.senderDisplay || "-";
    const rawTs = session.receivedAt || "";
    const shortTime = rawTs.length >= 19 ? rawTs.slice(11, 19) : rawTs || "--:--:--";
    const cardTimeEl = document.getElementById("judge-card-time");
    if (cardTimeEl) cardTimeEl.textContent = shortTime;

    const verifyBadge = document.getElementById("judge-verify-badge");
    if (verifyBadge) verifyBadge.textContent = "✓ Verify.MN баталгаажсан";

    const prefixRow = document.getElementById("judge-prefix-row");
    const prefVal = document.getElementById("judge-prefix");
    if (session.prefixStripped) {
      if (prefixRow) prefixRow.style.display = "flex";
      prefVal.textContent = session.prefixStripped;
    } else if (prefixRow) {
      prefixRow.style.display = "none";
    }

    const sampleChip = document.getElementById("judge-sample-chip");
    sampleChip.style.display = session.isSampleResult ? "inline-flex" : "none";

    document.getElementById("judge-sms-text").innerHTML = formatRedactedHtml(session.redactedText);

    const cardEl = document.getElementById("incoming-sms-card");
    if (cardEl && state.lastRenderedSmsId !== session.requestId) {
      state.lastRenderedSmsId = session.requestId;
      cardEl.classList.remove("sms-card-enter");
      void cardEl.offsetWidth;
      cardEl.classList.add("sms-card-enter");
    }

    const prevWrap = document.getElementById("sms-prev-history");
    const prevListEl = document.getElementById("sms-prev-list");
    if (prevWrap && prevListEl) {
      const srcHist = state.mode === "live" ? state.liveHistory : state.sampleHistory;
      const items = srcHist.filter((it) => it && it.requestId !== session.requestId);
      if (items.length > 0) {
        prevWrap.style.display = "flex";
        prevListEl.innerHTML = items
          .map((prev) => {
            const pTs = prev.receivedAt || "";
            const pTime = pTs.length >= 16 ? pTs.slice(11, 16) : pTs || "--:--";
            return `
              <div class="sms-prev-item">
                <span class="sms-prev-time mono">${esc(pTime)}</span>
                <span class="sms-prev-sender mono">${esc(prev.senderDisplay || "-")}</span>
                <span class="sms-prev-text">${esc(prev.redactedText || "")}</span>
              </div>`;
          })
          .join("");
      } else {
        prevWrap.style.display = "none";
        prevListEl.innerHTML = "";
      }
    }
  }

  // ===========================
  // RENDER CENTER COLUMN (STEPS 1, 2, 3)
  // ===========================
  function setStepPill(pillEl, cardEl, status, label) {
    const st = status || "waiting";
    cardEl.setAttribute("data-status", st);
    pillEl.className = `state-pill state-${st}`;
    pillEl.textContent = label || "Хүлээж байна";
  }

  function renderCenterColumn(session) {
    const totalBadge = document.getElementById("center-latency-badge");
    const mlCard = document.getElementById("step-ml");
    const mlPill = document.getElementById("ml-state-pill");
    const mlBody = document.getElementById("ml-body");

    const regCard = document.getElementById("step-registry");
    const regPill = document.getElementById("reg-state-pill");
    const regBody = document.getElementById("reg-body");

    const llmCard = document.getElementById("step-llm");
    const llmPill = document.getElementById("llm-state-pill");
    const llmBody = document.getElementById("llm-body");
    const llmSampleTag = document.getElementById("llm-sample-tag");

    if (!session) {
      totalBadge.style.display = "none";
      setStepPill(mlPill, mlCard, "waiting", "Хүлээж байна");
      mlBody.className = "step-body step-body-muted";
      mlBody.textContent = "Зурвас ирэхийг хүлээж байна.";

      setStepPill(regPill, regCard, "waiting", "Хүлээж байна");
      regBody.className = "step-body step-body-muted";
      regBody.textContent = "Бүтэн утгаар харьцуулж, зөвхөн дэлгэц дээр далдална.";

      setStepPill(llmPill, llmCard, "waiting", "Хүлээж байна");
      llmSampleTag.style.display = "none";
      llmBody.className = "step-body step-body-muted";
      llmBody.textContent = "ML болон бүртгэлийн баримтад үндэслэн тайлбар үүсгэнэ.";
      return;
    }

    if (session.totalLatencyMs > 0) {
      totalBadge.style.display = "inline-block";
      totalBadge.textContent = `${session.totalLatencyMs} ms`;
    } else {
      totalBadge.style.display = "none";
    }

    // STEP 1: ML
    const ml = session.steps.ml || {};
    setStepPill(mlPill, mlCard, ml.status, ml.statusLabel);
    if (ml.status === "done") {
      mlBody.className = "step-body";
      const probsHtml = ["SCAM_RISK", "SAFE_NOTICE", "PROMO_SPAM", "NORMAL"]
        .map((cls) => {
          const pct = (ml.probabilitiesPct && ml.probabilitiesPct[cls] !== undefined)
            ? ml.probabilitiesPct[cls]
            : ((ml.probabilities && ml.probabilities[cls]) || 0) * 100;
          return `
            <div class="prob-item">
              <span>${esc(SHORT_CLASS_LABEL[cls] || cls)}</span>
              <div class="prob-track"><div class="prob-fill" style="width:${Number(pct).toFixed(1)}%;background:${BAR_COLORS[cls]};"></div></div>
              <span class="mono" style="text-align:right;">${Number(pct).toFixed(1)}%</span>
            </div>`;
        })
        .join("");

      const rulesHtml = (ml.ruleSignals || []).length
        ? `<div class="rule-signals-row">${ml.ruleSignals
            .map((s) => `<span class="rule-chip">${esc(s.label)} · <em>${esc(s.source)}</em></span>`)
            .join("")}</div>`
        : "";

      mlBody.innerHTML = `
        <div class="ml-top-row">
          <span class="ml-class-pill ml-${esc(ml.predictedLabel)}">${esc(ml.labelMn)}</span>
          <span class="step-source-sub mono">${esc(ml.modelName || "Сургасан ML")} · ${ml.latencyMs} ms</span>
        </div>
        <div class="ml-bars-compact">${probsHtml}</div>
        ${rulesHtml}
      `;
    } else if (ml.status === "running") {
      mlBody.className = "step-body step-body-muted";
      mlBody.textContent = "Сургасан ML загвар болон дүрмийн шинжийг тооцоолж байна...";
    } else {
      mlBody.className = "step-body step-body-muted";
      mlBody.textContent = "Хүлээж байна.";
    }

    // STEP 2: REGISTRY
    const reg = session.steps.registry || {};
    setStepPill(regPill, regCard, reg.status, reg.statusLabel);
    if (reg.status === "done") {
      regBody.className = "step-body";
      const uiCode = reg.uiCode || "NOTHING_TO_COMPARE";
      const sym = uiCode === "MISMATCH" ? "≠" : uiCode === "MATCHED" ? "=" : "?";
      const pairClass = uiCode === "MISMATCH" ? "is-mismatch" : uiCode === "MATCHED" ? "is-matched" : "";

      regBody.innerHTML = `
        <div class="reg-verdict-banner reg-${esc(uiCode)}">${esc(reg.verdictMn)}</div>
        <div class="compare-pair ${pairClass}">
          <div class="compare-label compare-col-left">${esc(reg.smsSideLabel)}</div>
          <div class="compare-label compare-col-right">${esc(reg.regSideLabel)}</div>
          <div class="compare-val compare-val-sms compare-col-left">${esc(reg.smsSideValue)}</div>
          <div class="compare-symbol">${sym}</div>
          <div class="compare-val compare-col-right">${esc(reg.regSideValue)}</div>
        </div>
        <div class="reg-policy-note">${esc(reg.policyNoteMn)}</div>
      `;
    } else if (reg.status === "running") {
      regBody.className = "step-body step-body-muted";
      regBody.textContent = "Зурвасын бүтэн данс ба домэйнийг байгууллагын бүртгэлтэй тулгаж байна...";
    } else {
      regBody.className = "step-body step-body-muted";
      regBody.textContent = "ML ангилал дуусахыг хүлээж байна.";
    }

    // STEP 3: LLM
    const llm = session.steps.llm || {};
    setStepPill(llmPill, llmCard, llm.status, llm.statusLabel);
    llmSampleTag.style.display = llm.isSampleResult ? "inline-flex" : "none";

    if (llm.status === "done" || llm.status === "skipped" || llm.status === "error") {
      llmBody.className = "step-body";
      const latTxt = llm.latencyMs > 0 ? `${llm.latencyMs} ms` : "0 ms";
      const injNote = llm.promptInjectionBlocked
        ? `<span style="color:var(--accent-text);font-weight:700;">Prompt Injection тусгаарлагдсан</span>`
        : "";
      llmBody.innerHTML = `
        <div class="llm-expl-box">${esc(llm.explanationMn)}</div>
        <div class="llm-meta-line">
          <span>Эх үүсвэр: <strong>${esc(llm.sourceLabel || "-")}</strong> · ${latTxt}</span>
          ${injNote}
        </div>
      `;
    } else if (llm.status === "running") {
      llmBody.className = "step-body step-body-muted";
      llmBody.textContent = "ML болон бүртгэлийн баримтад тулгуурлан иргэний тайлбар үүсгэж байна...";
    } else {
      llmBody.className = "step-body step-body-muted";
      llmBody.textContent = "Тулгалтын үр дүн гарахыг хүлээж байна.";
    }
  }

  // ===========================
  // RENDER RIGHT COLUMN: PHONES
  // ===========================
  function renderPhonePreview(session) {
    const sampleBadge = document.getElementById("citizen-sample-badge");
    const iosContact = document.getElementById("ios-contact-name");
    const iosContent = document.getElementById("ios-screen-content");
    const nokiaContent = document.getElementById("nokia-screen-content");
    const silentNote = document.getElementById("silent-pass-note");
    const silentTitle = document.getElementById("silent-pass-title");
    const silentBody = document.getElementById("silent-pass-body");
    const nokiaCaptionBox = document.getElementById("nokia-full-caption");
    const nokiaCapHead = document.getElementById("nokia-cap-headline");
    const nokiaCapBody = document.getElementById("nokia-cap-body");

    if (!session) {
      sampleBadge.style.display = "none";
      if (iosContact) iosContact.textContent = "Зурвас";
      iosContent.innerHTML = `<div class="phone-idle-hint">Шалгалт дуусахад иргэнд очих анхааруулга энд харагдана</div>`;
      nokiaContent.innerHTML = `<div class="nokia-idle-hint">Шинэ SMS хүлээж байна</div>`;
      if (silentNote) silentNote.style.display = "none";
      nokiaCaptionBox.style.display = "none";
      return;
    }

    const hhmm = (session.receivedAt || "").slice(11, 16) || "09:41";
    document.getElementById("ios-clock").textContent = hhmm;
    document.getElementById("nokia-clock").textContent = hhmm;
    if (iosContact) iosContact.textContent = session.senderDisplay || "Илгээгч";

    const citizen = session.citizen;
    if (!citizen) {
      sampleBadge.style.display = session.isSampleResult ? "inline-flex" : "none";
      iosContent.innerHTML = `
        <div class="ios-chat-timestamp">Зурвас · SMS · Өнөөдөр ${esc(hhmm)}</div>
        <div class="ios-sms-bubble">${formatRedactedHtml(session.redactedText)}</div>
        <div class="ios-alert-card ios-alert-pending">
          SafeSMS шалгалт хийгдэж байна...
        </div>
      `;
      nokiaContent.innerHTML = `
        <div class="nokia-sms-snippet"><strong>${esc(session.senderDisplay)}:</strong> ${esc(session.redactedText)}</div>
        <div class="nokia-idle-hint">Шалгаж байна...</div>
      `;
      if (silentNote) silentNote.style.display = "none";
      nokiaCaptionBox.style.display = "none";
      return;
    }

    sampleBadge.style.display = citizen.isSampleResult ? "inline-flex" : "none";
    const isSilentPass = citizen.level === "safe";

    // iPhone 17 Pro Max screen (safe messages pass silently with no in-screen green box)
    iosContent.innerHTML = isSilentPass
      ? `
        <div class="ios-chat-timestamp">Зурвас · SMS · Өнөөдөр ${esc(hhmm)}</div>
        <div class="ios-sms-bubble">${formatRedactedHtml(session.redactedText)}</div>
      `
      : `
        <div class="ios-chat-timestamp">Зурвас · SMS · Өнөөдөр ${esc(hhmm)}</div>
        <div class="ios-sms-bubble">${formatRedactedHtml(session.redactedText)}</div>
        <div class="ios-alert-card ios-alert-${esc(citizen.level)}">
          <div class="ios-alert-title">${esc(citizen.headlineMn)}</div>
          <div>${esc(citizen.explanationMn)}</div>
        </div>
      `;

    // Nokia 3310 (2017) 2.4" LCD compact screen
    nokiaContent.innerHTML = isSilentPass
      ? `
        <div class="nokia-sms-snippet">
          <strong>${esc(session.senderDisplay)}:</strong> ${esc(session.redactedText)}
        </div>
      `
      : `
        <div class="nokia-banner nokia-banner-${esc(citizen.level)}">
          ${esc(citizen.nokiaShortMn)}
        </div>
        <div class="nokia-sms-snippet">
          <strong>${esc(session.senderDisplay)}:</strong> ${esc(session.redactedText)}
        </div>
      `;

    // Presenter-only note underneath phone on safe Silent Pass
    if (silentNote) {
      if (isSilentPass) {
        silentNote.style.display = "block";
        if (silentTitle) silentTitle.textContent = "✓ Аюулгүй · Silent Pass";
        if (silentBody) {
          silentBody.textContent = citizen.headlineMn
            ? `${citizen.headlineMn} — эрсдэл илрээгүй тул иргэний утсанд нэмэлт анхааруулга SMS илгээгээгүй.`
            : "Эрсдэл илрээгүй тул иргэний утсанд нэмэлт анхааруулга SMS илгээгээгүй.";
        }
      } else {
        silentNote.style.display = "none";
      }
    }

    // Auditorium-readable full caption strictly visible when Nokia 3310 (2017) is active and warning is shown
    if (state.device === "nokia" && !isSilentPass) {
      nokiaCaptionBox.style.display = "block";
      nokiaCapHead.textContent = citizen.headlineMn;
      nokiaCapBody.textContent = citizen.explanationMn;
    } else {
      nokiaCaptionBox.style.display = "none";
    }
  }

  function renderAll() {
    const session = getActiveSession();
    updateConnectionBadge();
    updateSignalRail(session);
    renderLeftColumn(session);
    renderCenterColumn(session);
    renderPhonePreview(session);
  }

  // ===========================
  // MODE & DEVICE SWITCHERS
  // ===========================
  function switchMode(newMode) {
    if (newMode === state.mode) return;
    state.mode = newMode;
    document.getElementById("mode-live-btn").classList.toggle("active", newMode === "live");
    document.getElementById("mode-sample-btn").classList.toggle("active", newMode === "sample");
    document.getElementById("mode-live-btn").setAttribute("aria-selected", String(newMode === "live"));
    document.getElementById("mode-sample-btn").setAttribute("aria-selected", String(newMode === "sample"));

    document.getElementById("live-subbar").classList.toggle("active", newMode === "live");
    document.getElementById("sample-subbar").classList.toggle("active", newMode === "sample");

    renderAll();

    // Жишээ горим руу анх шилжихэд 1-р жишээг автоматаар эсвэл хүлээж байж ажиллуулна
    if (newMode === "sample" && !state.sampleSession) {
      runSampleTrial("mismatch_payment");
    }
  }

  function switchDevice(dev) {
    if (dev === state.device) return;
    state.device = dev;
    document.getElementById("btn-device-iphone").classList.toggle("active", dev === "iphone");
    document.getElementById("btn-device-nokia").classList.toggle("active", dev === "nokia");
    document.getElementById("frame-iphone").classList.toggle("active", dev === "iphone");
    document.getElementById("frame-nokia").classList.toggle("active", dev === "nokia");
    // Ямар ч API хүсэлт явуулахгүй, идэвхтэй үр дүнг хэвээр үлдээж зөвхөн утасны дүрслэлийг шинэчилнэ
    renderPhonePreview(getActiveSession());
  }

  // ===========================
  // SAMPLE TRIALS (ONLINE OR OFFLINE BUNDLE)
  // ===========================
  async function preloadSamples() {
    try {
      const res = await fetch("/api/samples");
      if (!res.ok) return;
      const data = await res.json();
      (data.catalog || []).forEach((item) => {
        if (item && item.id) {
          state.sampleCatalog[item.id] = item;
        }
      });
      (data.offline_bundle || []).forEach((item) => {
        if (item.sample && item.sample.id) {
          state.sampleBundles[item.sample.id] = item;
        }
      });
    } catch (_) {
      // Сервер тасарсан ч аль хэдийн хадгалсан багц ажиллана
    }
  }

  async function playSampleStages(payload, token, prevKey) {
    if (!payload || !Array.isArray(payload.stages) || token !== state.sampleRunToken) {
      return;
    }
    const stages = payload.stages;
    if (state.sampleSession && (!prevKey || state.sampleSession.sampleId !== prevKey || prevKey === "custom")) {
      state.sampleHistory = pushToHistory(state.sampleHistory, state.sampleSession, prevKey !== "custom");
    }
    for (let i = 0; i < stages.length; i++) {
      if (token !== state.sampleRunToken || state.mode !== "sample") return;
      state.sampleSession = stages[i];
      renderAll();
      if (i < stages.length - 1) {
        await new Promise((r) => setTimeout(r, 240));
      }
    }
  }

  async function runSampleTrial(sampleId) {
    state.selectedSampleId = sampleId;
    const selEl = document.getElementById("sample-select");
    if (selEl && selEl.value !== sampleId) {
      selEl.value = sampleId;
    }

    const inputEl = document.getElementById("custom-sms-input");
    const catItem = state.sampleCatalog[sampleId];
    if (inputEl && catItem && catItem.display_text) {
      inputEl.value = catItem.display_text;
    }

    const token = ++state.sampleRunToken;
    let payload = null;
    try {
      const res = await fetch(`/api/samples/${encodeURIComponent(sampleId)}/run`, { method: "POST" });
      if (res.ok) {
        payload = await res.json();
      }
    } catch (_) {
      payload = null;
    }

    if (!payload) {
      payload = state.sampleBundles[sampleId] || null;
    }
    if (inputEl && !inputEl.value && payload && payload.stages && payload.stages.length) {
      inputEl.value = payload.stages[0].redactedText || "";
    }
    await playSampleStages(payload, token, sampleId);
  }

  async function runCustomSms(rawText) {
    const text = (rawText || "").trim();
    if (!text) return;
    if (state.mode !== "sample") {
      switchMode("sample");
    }
    const selEl = document.getElementById("sample-select");
    if (selEl) selEl.value = "__custom__";
    const btn = document.getElementById("btn-run-custom-sms");
    const origText = btn ? btn.textContent : "Шалгах";
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Шалгаж байна...";
    }

    const token = ++state.sampleRunToken;
    try {
      const res = await fetch("/api/samples/custom/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      if (!res.ok) return;
      const payload = await res.json();
      await playSampleStages(payload, token, "custom");
    } catch (err) {
      console.error(err);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = origText;
      }
    }
  }

  // ===========================
  // REAL-TIME SSE CLIENT (STRICT requestId BINDING)
  // ===========================
  function connectSSE() {
    const es = new EventSource("/api/events");

    es.onopen = () => {
      state.sseConnected = true;
      state.sseError = false;
      updateConnectionBadge();
    };

    es.onerror = () => {
      state.sseConnected = false;
      state.sseError = true;
      updateConnectionBadge();
    };

    es.addEventListener("status", (e) => {
      try {
        const d = JSON.parse(e.data);
        state.verifyConfigured = Boolean(d.verify_configured);
        state.shortCode = d.short_code || "144773";
        state.rulePrefix = d.rule_prefix || "";
        state.llmConfigured = Boolean(d.llm_configured);
        state.llmProvider = d.llm_provider || "Тохируулаагүй";
        state.sseConnected = true;
        state.sseError = false;

        if (d.latest_live && (!state.liveSession || d.latest_live.sequenceNo > state.liveSession.sequenceNo)) {
          if (state.liveSession && state.liveSession.requestId !== d.latest_live.requestId) {
            const prev = state.historyById[state.liveSession.requestId] || state.liveSession;
            state.liveHistory = pushToHistory(state.liveHistory, prev, false);
          }
          state.liveSession = d.latest_live;
          state.historyById[d.latest_live.requestId] = d.latest_live;
        }
        if (state.mode === "live") renderAll();
        else updateConnectionBadge();
      } catch (err) {
        console.error(err);
      }
    });

    es.addEventListener("sms_received", (e) => {
      try {
        const evt = JSON.parse(e.data);
        state.historyById[evt.requestId] = evt;
        if (!state.liveSession || evt.sequenceNo >= state.liveSession.sequenceNo) {
          if (state.liveSession && state.liveSession.requestId !== evt.requestId) {
            const prev = state.historyById[state.liveSession.requestId] || state.liveSession;
            state.liveHistory = pushToHistory(state.liveHistory, prev, false);
          }
          state.liveSession = evt;
          if (state.mode === "live") renderAll();
        }
      } catch (err) {
        console.error(err);
      }
    });

    function handleProgressEvent(e) {
      try {
        const evt = JSON.parse(e.data);
        state.historyById[evt.requestId] = evt;
        // Хатуу requestId холбоос: зөвхөн одоо харагдаж буй ижил requestId-тай зурвасыг шинэчилнэ!
        if (state.liveSession && state.liveSession.requestId === evt.requestId) {
          state.liveSession = evt;
          if (state.mode === "live") renderAll();
        } else {
          const idx = state.liveHistory.findIndex((h) => h.requestId === evt.requestId);
          if (idx !== -1) state.liveHistory[idx] = evt;
        }
      } catch (err) {
        console.error(err);
      }
    }

    es.addEventListener("step_update", handleProgressEvent);
    es.addEventListener("inspection_complete", handleProgressEvent);
  }

  // ===========================
  // RESEARCH / WATCHLIST MODAL
  // ===========================
  let modalBenchLoaded = false;
  async function loadBenchmarks() {
    if (modalBenchLoaded) return;
    try {
      const res = await fetch("/api/benchmarks");
      if (!res.ok) return;
      const payload = await res.json();
      const b = payload.benchmark;
      modalBenchLoaded = true;

      const ab = b.ablation_table_locked_test;
      const s4 = ab.Stage4_full_safesms_2tier;
      const m0 = ab.M0_old_keyword;
      const ov = s4.overall;
      const rt = b.redteam_locked;

      document.getElementById("kpi-grid").innerHTML = `
        <div class="kpi-card">
          <div class="kpi-label">Шат 4 Macro-F1 (Locked Test n=${b.test_set_size})</div>
          <div class="kpi-val">${(ov.macro_f1 * 100).toFixed(1)}%</div>
          <div class="kpi-sub">Acc ${(ov.accuracy * 100).toFixed(1)}% · SCAM F1 ${(ov.scam_f1 * 100).toFixed(1)}%</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">SAFE_NOTICE Буруу Андуурал</div>
          <div class="kpi-val" style="color:var(--safe);">${(ov.safe_notice_fpr * 100).toFixed(2)}%</div>
          <div class="kpi-sub">Хуучин M0 дүрэм: ${(m0.overall.safe_notice_fpr * 100).toFixed(1)}% (${m0.overall.safe_notice_false_alarms}/${m0.overall.safe_notice_support})</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Red-Team Халдлагын Шалгалт</div>
          <div class="kpi-val">${rt.passed} / ${rt.total}</div>
          <div class="kpi-sub">Давсан: ${rt.pass_rate_pct}% (Prompt Injection + Homoglyph)</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Хурд &amp; Tier-2 Дуудалт</div>
          <div class="kpi-val">${s4.latency_p50_ms} ms</div>
          <div class="kpi-sub">P95: ${s4.latency_p95_ms} ms · Tier-2: ${s4.tier2_call_rate_pct}%</div>
        </div>
      `;

      const order = [
        "M0_old_keyword",
        "Stage1_foreign_zero_shot",
        "Stage2_mn_cyrillic",
        "Opt1_stage3_latin_char_default",
        "Opt2_cost_sensitive",
        "Opt3_groupkfold_tuned",
        "Opt4_oof_calibrated_v2",
        "M15_ml_plus_watchlist",
        "Stage4_full_safesms_2tier",
      ];
      document.getElementById("ablation-tbody").innerHTML = order
        .filter((k) => ab[k])
        .map((k) => {
          const m = ab[k].overall;
          const hi = k === "Stage4_full_safesms_2tier" || k === "Opt4_oof_calibrated_v2" ? "highlight-row" : "";
          return `
            <tr class="${hi}">
              <td>${esc(STAGE_NAMES_MN[k] || k)}</td>
              <td>${(m.accuracy * 100).toFixed(1)}%</td>
              <td>${(m.macro_f1 * 100).toFixed(1)}%</td>
              <td>${(m.scam_f1 * 100).toFixed(1)}%</td>
              <td>${(m.safe_notice_fpr * 100).toFixed(2)}% (${m.safe_notice_false_alarms}/${m.safe_notice_support})</td>
            </tr>`;
        })
        .join("");

      const labels = ["NORMAL", "SAFE_NOTICE", "PROMO_SPAM", "SCAM_RISK"];
      const cm = ov.confusion_matrix;
      let cmHtml = `<div class="cm-grid"><div class="cm-cell" style="background:var(--surface-alt);">Бодит \\ Таамаг</div>`;
      labels.forEach((l) => (cmHtml += `<div class="cm-cell" style="background:var(--surface-alt);">${esc(l)}</div>`));
      labels.forEach((yt) => {
        cmHtml += `<div class="cm-cell" style="background:var(--surface-alt);">${esc(yt)}</div>`;
        labels.forEach((yp) => {
          const val = cm[yt][yp] || 0;
          const cls = yt === yp ? "cm-diag" : val > 0 ? "cm-err" : "";
          cmHtml += `<div class="cm-cell ${cls}">${val}</div>`;
        });
      });
      cmHtml += `</div>`;
      document.getElementById("cm-matrix").innerHTML = cmHtml;

      const sp = b.capstone_special_checks || {};
      document.getElementById("special-checks").innerHTML = `
        <div class="step-source-sub">
          Ижил дансны хос контекст (5000123456): <strong>${sp.dual_context_same_account_pass ? "PASS" : "FAIL"}</strong> ·
          OTP санамжийн засалт: <strong>${sp.figma_otp_warning_bug_fixed ? "PASS" : "FAIL"}</strong>
        </div>
      `;
    } catch (err) {
      console.error(err);
    }
  }

  async function loadWatchlist() {
    const res = await fetch("/api/watchlist");
    const list = await res.json();
    document.getElementById("watchlist-tbody").innerHTML = list
      .map(
        (org) => `
        <tr>
          <td><strong>${esc(org.id)}</strong><br/><span class="step-source-sub">${esc(org.name)}</span></td>
          <td>${esc(org.category)}</td>
          <td class="mono">${esc((org.ibans || []).concat(org.accounts || []).join(", ") || "QPay")}</td>
          <td class="mono">${esc((org.official_domains || []).join(", "))}</td>
        </tr>`
      )
      .join("");
  }

  async function loadLogs() {
    const res = await fetch("/api/logs");
    const logs = await res.json();
    document.getElementById("soc-logs-tbody").innerHTML = logs.length
      ? logs
          .map(
            (l) => `
            <tr>
              <td class="mono">${esc(l.timestamp)}</td>
              <td><strong>${esc(l.sender)}</strong></td>
              <td>${esc(l.text_preview)}</td>
              <td>${esc(l.predicted_label)}</td>
              <td>${esc(l.registry_status)}</td>
              <td>${l.tier2_called ? "Тийм" : "Үгүй"}</td>
              <td class="mono">${l.latency_ms} ms</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="7" style="text-align:center;color:var(--ink-soft);">Одоогоор шалгалтын лог байхгүй байна.</td></tr>`;
  }

  // ===========================
  // THEME SWITCHER (LIGHT / DARK)
  // ===========================
  let themeSwitchTimer = null;
  function applyTheme(theme, animate) {
    const next = theme === "dark" ? "dark" : "light";
    state.theme = next;
    const root = document.documentElement;
    if (animate) {
      root.classList.add("theme-switching");
      if (themeSwitchTimer) clearTimeout(themeSwitchTimer);
      themeSwitchTimer = setTimeout(() => root.classList.remove("theme-switching"), 320);
    }
    root.setAttribute("data-theme", next);
    const lightBtn = document.getElementById("theme-light-btn");
    const darkBtn = document.getElementById("theme-dark-btn");
    if (lightBtn && darkBtn) {
      const isLight = next === "light";
      lightBtn.classList.toggle("active", isLight);
      darkBtn.classList.toggle("active", !isLight);
      lightBtn.setAttribute("aria-pressed", String(isLight));
      darkBtn.setAttribute("aria-pressed", String(!isLight));
    }
    try {
      localStorage.setItem("safesms_theme", next);
    } catch (_) {}
  }

  function initTheme() {
    let saved = document.documentElement.getAttribute("data-theme");
    if (saved !== "dark" && saved !== "light") {
      try {
        saved = localStorage.getItem("safesms_theme");
      } catch (_) {}
    }
    applyTheme(saved === "dark" ? "dark" : "light", false);
  }

  // ===========================
  // WIRE EVENTS
  // ===========================
  document.getElementById("theme-light-btn").addEventListener("click", () => applyTheme("light", true));
  document.getElementById("theme-dark-btn").addEventListener("click", () => applyTheme("dark", true));

  document.getElementById("mode-live-btn").addEventListener("click", () => switchMode("live"));
  document.getElementById("mode-sample-btn").addEventListener("click", () => switchMode("sample"));

  const sampleSelect = document.getElementById("sample-select");
  if (sampleSelect) {
    sampleSelect.addEventListener("change", (e) => {
      const val = e.target.value;
      if (!val || val === "__custom__") return;
      runSampleTrial(val);
    });
  }

  const customSmsForm = document.getElementById("custom-sms-form");
  if (customSmsForm) {
    customSmsForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const inputEl = document.getElementById("custom-sms-input");
      if (inputEl && inputEl.value.trim()) {
        runCustomSms(inputEl.value.trim());
      }
    });
  }

  document.getElementById("btn-device-iphone").addEventListener("click", () => switchDevice("iphone"));
  document.getElementById("btn-device-nokia").addEventListener("click", () => switchDevice("nokia"));

  const modal = document.getElementById("research-modal");
  document.getElementById("btn-open-research").addEventListener("click", () => {
    modal.style.display = "flex";
    loadBenchmarks();
    loadWatchlist();
    loadLogs();
  });
  document.getElementById("btn-close-modal").addEventListener("click", () => {
    modal.style.display = "none";
  });
  modal.addEventListener("click", (e) => {
    if (e.target === modal) modal.style.display = "none";
  });

  document.querySelectorAll(".modal-tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".modal-tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".modal-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(btn.getAttribute("data-mtab")).classList.add("active");
    });
  });

  document.getElementById("btn-refresh-logs").addEventListener("click", loadLogs);

  document.getElementById("btn-wl-test").addEventListener("click", async () => {
    const text = document.getElementById("wl-test-input").value.trim();
    if (!text) return;
    const res = await fetch("/api/watchlist/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
    const v = await res.json();
    const el = document.getElementById("wl-test-result");
    el.style.display = "block";
    el.innerHTML = `<strong>${esc(v.status)}</strong> · ${esc(v.reason_mn)}`;
  });

  document.getElementById("wl-add-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = document.getElementById("wl-id").value.trim();
    const name = document.getElementById("wl-name").value.trim();
    const aliases = document.getElementById("wl-aliases").value.split(",").map((s) => s.trim()).filter(Boolean);
    const dom = document.getElementById("wl-domain").value.trim();
    const ib = document.getElementById("wl-iban").value.trim();
    const acc = document.getElementById("wl-acc").value.trim();
    const msgEl = document.getElementById("wl-add-msg");

    const res = await fetch("/api/watchlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id,
        name,
        aliases,
        official_domains: dom ? [dom] : [],
        ibans: ib ? [ib] : [],
        accounts: acc ? [acc] : [],
      }),
    });
    const out = await res.json();
    if (!res.ok) {
      msgEl.style.color = "var(--accent-text)";
      msgEl.textContent = out.detail || "Алдаа гарлаа.";
    } else {
      msgEl.style.color = "var(--safe)";
      msgEl.textContent = out.message;
      loadWatchlist();
    }
  });

  // Boot
  initTheme();
  renderAll();
  preloadSamples();
  connectSSE();
})();
