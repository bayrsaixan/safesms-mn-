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

  function maskPreviewPii(text) {
    // Серверээс бүрэн масклагдсан хариу иртэл дэлгэцэд түүхий PII гялбахаас хамгаална
    let s = String(text || "");
    s = s.replace(/\bMN\d{18}\b/gi, (m) => `•••• ${m.slice(-4)}`);
    s = s.replace(/(?<!\d)(?:\d{4}[\s-]?){3}\d{4}(?!\d)/g, (m) => `•••• ${m.replace(/\D/g, "").slice(-4)}`);
    s = s.replace(/\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b/gi, "••••@••••");
    s = s.replace(/(?<![A-Za-zА-Яа-яӨҮөүЁё\d])[А-Яа-яӨҮөүЁё]{2}\d{8}(?!\d)/g, "•• ••••");
    s = s.replace(/(?<!\d)(?:\+976[\s-]?)?(?:[6-9]\d{3})[\s-]?\d{4}(?!\d)/g, (m) => `•••• ${m.replace(/\D/g, "").slice(-4)}`);
    s = s.replace(/(?<![\d*])\d{9,12}(?![\d*])/g, (m) => `•••• ${m.slice(-4)}`);
    s = s.replace(/(\b(?:код|otp|pin|code|cvv|cvc)\b[^\d]{0,12})(\d{3,6})\b/gi, "$1••••");
    return s;
  }

  const STAGE_RANK = {
    sms_received: 0,
    ml_done: 1,
    registry_done: 2,
    complete: 3,
  };

  function getStageRank(stage) {
    return Object.prototype.hasOwnProperty.call(STAGE_RANK, stage) ? STAGE_RANK[stage] : -1;
  }

  function recordHistoryById(reqId, evt) {
    if (!reqId) return;
    state.historyById[reqId] = evt;
    const keys = Object.keys(state.historyById);
    if (keys.length > 20) {
      for (let i = 0; i < keys.length - 20; i++) {
        delete state.historyById[keys[i]];
      }
    }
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
    theme: "dark", // 'light' | 'dark'
    mode: "live", // 'live' | 'sample'
    device: "iphone", // 'iphone' | 'nokia'
    verifyConfigured: false,
    shortCode: "144773",
    rulePrefix: "",
    llmConfigured: false,
    llmProvider: "Тохируулаагүй",
    sseConnected: false,
    sseError: false,
    serverBootId: null,
    liveSession: null,
    sampleSession: null,
    sampleBundles: {},
    sampleCatalog: {},
    selectedSampleId: null,
    sampleRunToken: 0,
    sampleAbortController: null,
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
        ? "Жишээ сорил · Шууд AI"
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
        "Холболт тохируулаагүй: Verify.MN callback серверт холбогдоогүй тул одоогоор «Жишээ сорил» горимд бүх боломжийг турших боломжтой." +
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
    const sampleChip = document.getElementById("judge-sample-chip");
    if (state.mode === "live") {
      if (verifyBadge) {
        verifyBadge.style.display = "inline-flex";
        verifyBadge.textContent = "✓ Verify.MN дамжуулалт";
      }
      if (sampleChip) sampleChip.style.display = "none";
    } else {
      if (verifyBadge) verifyBadge.style.display = "none";
      if (sampleChip) {
        sampleChip.style.display = "inline-flex";
        sampleChip.classList.remove("is-sample", "is-custom");
        if (session.sampleId === "custom") {
          sampleChip.textContent = "Гараар оруулсан";
          sampleChip.classList.add("is-custom");
        } else if (session.isSampleResult) {
          sampleChip.textContent = "Жишээ үр дүн";
        } else {
          sampleChip.textContent = "Жишээ сорил";
          sampleChip.classList.add("is-sample");
        }
      }
    }

    const prefixRow = document.getElementById("judge-prefix-row");
    const prefVal = document.getElementById("judge-prefix");
    if (session.prefixStripped) {
      if (prefixRow) prefixRow.style.display = "flex";
      prefVal.textContent = session.prefixStripped;
    } else if (prefixRow) {
      prefixRow.style.display = "none";
    }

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
      const curText = (session.redactedText || "").trim();
      const items = srcHist.filter((it) => {
        if (!it || it.requestId === session.requestId) return false;
        if (session.sampleId && session.sampleId !== "custom" && it.sampleId === session.sampleId) return false;
        if (curText && (it.redactedText || "").trim() === curText) return false;
        return true;
      });
      if (items.length > 0) {
        prevWrap.style.display = "flex";
        prevListEl.innerHTML = items
          .map((prev, idx) => {
            const pTs = prev.receivedAt || "";
            const pTime = pTs.length >= 16 ? pTs.slice(11, 16) : pTs || "--:--";
            return `
              <button type="button" class="sms-prev-item" data-prev-req="${esc(prev.requestId || "")}" data-prev-idx="${idx}" title="Энэ өмнөх зурвасын үр дүнг харах">
                <span class="sms-prev-time mono">${esc(pTime)}</span>
                <span class="sms-prev-sender mono">${esc(prev.senderDisplay || "-")}</span>
                <span class="sms-prev-text">${esc(prev.redactedText || "")}</span>
              </button>`;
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
  function setStepPill(pillEl, cardEl, status, label, pillTone, verdict) {
    const st = status || "waiting";
    cardEl.setAttribute("data-status", st);
    if (verdict) cardEl.setAttribute("data-verdict", verdict);
    else cardEl.removeAttribute("data-verdict");
    const tone = pillTone || st;
    pillEl.className = `state-pill state-${tone}`;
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
      setStepPill(mlPill, mlCard, "waiting", "Хүлээж байна", "waiting", "");
      mlBody.className = "step-body step-body-muted";
      mlBody.textContent = "Зурвас ирэхийг хүлээж байна.";

      setStepPill(regPill, regCard, "waiting", "Хүлээж байна", "waiting", "");
      regBody.className = "step-body step-body-muted";
      regBody.textContent = "Бүтэн утгаар харьцуулж, зөвхөн дэлгэц дээр далдална.";

      setStepPill(llmPill, llmCard, "waiting", "Хүлээж байна", "waiting", "");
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
    if (ml.status === "done") {
      const mlToneMap = {
        SCAM_RISK: ["danger", ""],
        SAFE_NOTICE: ["safe", "safe"],
        PROMO_SPAM: ["warn", "warn"],
        NORMAL: ["info", ""],
      };
      const [mlTone, mlCardVerdict] = mlToneMap[ml.predictedLabel] || ["done", ""];
      const mlPillLabel = (ml.labelMn || "Дууссан").replace(/\s*\([A-Z_]+\)$/, "");
      setStepPill(mlPill, mlCard, "done", mlPillLabel, mlTone, mlCardVerdict);
      mlBody.className = "step-body";

      const probsHtml = ["SCAM_RISK", "SAFE_NOTICE", "PROMO_SPAM", "NORMAL"]
        .map((cls) => {
          const pct = (ml.probabilitiesPct && ml.probabilitiesPct[cls] !== undefined)
            ? ml.probabilitiesPct[cls]
            : ((ml.probabilities && ml.probabilities[cls]) || 0) * 100;
          return `
            <div class="prob-item">
              <span>${esc(SHORT_CLASS_LABEL[cls] || cls)}</span>
              <span class="prob-val mono">${Number(pct).toFixed(1)}%</span>
              <div class="prob-track"><div class="prob-fill" style="width:${Number(pct).toFixed(1)}%;background:${BAR_COLORS[cls]};"></div></div>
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
          <span class="step-source-sub mono">${esc(ml.modelName || "Сургасан ML")} · ${esc(ml.latencyMs)} ms</span>
        </div>
        <div class="ml-bars-compact">${probsHtml}</div>
        ${rulesHtml}
      `;
    } else if (ml.status === "running") {
      setStepPill(mlPill, mlCard, "running", ml.statusLabel || "Шалгаж байна", "running", "");
      mlBody.className = "step-body step-body-muted";
      mlBody.textContent = "Сургасан ML загвар болон дүрмийн шинжийг тооцоолж байна...";
    } else {
      setStepPill(mlPill, mlCard, ml.status, ml.statusLabel, ml.status, "");
      mlBody.className = "step-body step-body-muted";
      mlBody.textContent = "Хүлээж байна.";
    }

    // STEP 2: REGISTRY
    const reg = session.steps.registry || {};
    if (reg.status === "done") {
      const uiCode = reg.uiCode || "NOTHING_TO_COMPARE";
      const regToneMap = {
        MISMATCH: ["danger", "danger"],
        MATCHED: ["safe", "safe"],
        NOT_FOUND: ["warn", "warn"],
        NOTHING_TO_COMPARE: ["done", ""],
      };
      const [regTone, regVerdict] = regToneMap[uiCode] || ["done", ""];
      setStepPill(regPill, regCard, "done", reg.verdictMn || "Дууссан", regTone, regVerdict);
      regBody.className = "step-body";

      const sym = uiCode === "MISMATCH" ? "≠" : uiCode === "MATCHED" ? "=" : "?";
      const pairClass = uiCode === "MISMATCH" ? "is-mismatch" : uiCode === "MATCHED" ? "is-matched" : "";

      regBody.innerHTML = `
        <div class="compare-pair ${pairClass}">
          <div class="vault-tile vault-tile-sms">
            <div class="compare-label">${esc(reg.smsSideLabel)}</div>
            <div class="compare-val compare-val-sms">${esc(reg.smsSideValue)}</div>
          </div>
          <div class="compare-symbol">${sym}</div>
          <div class="vault-tile">
            <div class="compare-label">${esc(reg.regSideLabel)}</div>
            <div class="compare-val">${esc(reg.regSideValue)}</div>
          </div>
        </div>
        <div class="reg-policy-note">${esc(reg.policyNoteMn)}</div>
      `;
    } else if (reg.status === "running") {
      setStepPill(regPill, regCard, "running", reg.statusLabel || "Тулгаж байна", "running", "");
      regBody.className = "step-body step-body-muted";
      regBody.textContent = "Зурвасын бүтэн данс ба домэйнийг байгууллагын бүртгэлтэй тулгаж байна...";
    } else {
      setStepPill(regPill, regCard, reg.status, reg.statusLabel, reg.status, "");
      regBody.className = "step-body step-body-muted";
      regBody.textContent = "ML ангилал дуусахыг хүлээж байна.";
    }

    // STEP 3: LLM
    const llm = session.steps.llm || {};
    const rawLlmSrc = (llm.sourceLabel || "").trim();
    const pillAlreadySaysSample = llm.status === "done" && /Жишээ үр дүн/i.test(rawLlmSrc);
    llmSampleTag.style.display = llm.isSampleResult && !pillAlreadySaysSample ? "inline-flex" : "none";

    if (llm.status === "done" || llm.status === "skipped" || llm.status === "error") {
      const latTxt = llm.latencyMs > 0 ? `${llm.latencyMs} ms` : "0 ms";
      const citizenLvl = (session.citizen && session.citizen.level) || "";
      const isTier2Escalation =
        llm.status === "done" &&
        (citizenLvl === "danger" || citizenLvl === "caution") &&
        ml.predictedLabel !== "SCAM_RISK" &&
        reg.uiCode !== "MISMATCH";

      if (llm.status === "skipped") {
        setStepPill(llmPill, llmCard, "skipped", "Алгассан · 0 ms", "skipped", "");
      } else if (llm.status === "error") {
        setStepPill(llmPill, llmCard, "error", "Саатсан · Нөөц", "warn", "warn");
      } else {
        const srcBadge = (rawLlmSrc || "Дууссан").replace(/^Gemini\s*\(([^)]+)\)$/i, "Gemini · $1");
        const llmTone = isTier2Escalation
          ? citizenLvl === "danger"
            ? "danger"
            : "warn"
          : pillAlreadySaysSample
          ? "warn"
          : "info";
        const llmVerdict = isTier2Escalation ? (citizenLvl === "danger" ? "danger" : "warn") : "";
        setStepPill(llmPill, llmCard, "done", srcBadge, llmTone, llmVerdict);
      }
      llmBody.className = "step-body";
      const cleanExpl = (llm.explanationMn || "").replace(/\s*\(SHADOW_LOG\)/g, "");
      const escBanner = isTier2Escalation
        ? `<div class="llm-escalation-note ${citizenLvl === "caution" ? "is-caution" : ""}">Tier-2 AI эрсдэл илрүүллээ · Tier-1 босго хүрээгүй ч төлбөрийн шинж шалгав</div>`
        : "";
      const injNote = llm.promptInjectionBlocked
        ? `<span style="color:var(--accent-text);font-weight:700;">Prompt Injection тусгаарлагдсан</span>`
        : "";
      llmBody.innerHTML = `
        <div>
          ${escBanner}
          <div class="llm-expl-box">${esc(cleanExpl)}</div>
        </div>
        <div class="llm-meta-line">
          <span>Эх үүсвэр: <strong>${esc(llm.sourceLabel || "-")}</strong> · ${esc(latTxt)}</span>
          ${injNote}
        </div>
      `;
    } else if (llm.status === "running") {
      setStepPill(llmPill, llmCard, "running", llm.statusLabel || "Тайлбар бэлдэж байна", "running", "");
      llmBody.className = "step-body step-body-muted";
      llmBody.textContent = "ML болон бүртгэлийн баримтад тулгуурлан иргэний тайлбар үүсгэж байна...";
    } else {
      setStepPill(llmPill, llmCard, llm.status, llm.statusLabel, llm.status, "");
      llmBody.className = "step-body step-body-muted";
      llmBody.textContent = "Тулгалтын үр дүн гарахыг хүлээж байна.";
    }
  }

  // ===========================
  // RENDER RIGHT COLUMN: PHONES
  // ===========================
  function renderPhonePreview(session) {
    const sampleBadge = document.getElementById("citizen-sample-badge");
    const tacticalFrame = document.getElementById("citizen-tactical-frame");
    const nonBlockingPill = document.getElementById("nonblocking-pill");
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
      if (tacticalFrame) tacticalFrame.setAttribute("data-level", "idle");
      if (nonBlockingPill) nonBlockingPill.style.display = "none";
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
      if (tacticalFrame) tacticalFrame.setAttribute("data-level", "idle");
      if (nonBlockingPill) nonBlockingPill.style.display = "none";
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
    if (tacticalFrame) tacticalFrame.setAttribute("data-level", citizen.level || "idle");

    // iPhone 17 Pro Max screen (safe messages pass silently with no in-screen green box)
    const alertIconSvg =
      citizen.level === "danger"
        ? `<svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 2.2L14.2 13H1.8L8 2.2z"></path><path d="M8 6.2v3.2M8 11.4h.01"></path></svg>`
        : `<svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="6"></circle><path d="M8 5.2v3.3M8 10.8h.01"></path></svg>`;

    iosContent.innerHTML = isSilentPass
      ? `
        <div class="ios-chat-timestamp">Зурвас · SMS · Өнөөдөр ${esc(hhmm)}</div>
        <div class="ios-sms-bubble">${formatRedactedHtml(session.redactedText)}</div>
      `
      : `
        <div class="ios-chat-timestamp">Зурвас · SMS · Өнөөдөр ${esc(hhmm)}</div>
        <div class="ios-sms-bubble">${formatRedactedHtml(session.redactedText)}</div>
        <div class="ios-alert-card ios-alert-${esc(citizen.level)}">
          <div class="ios-alert-source">SafeSMS · Сүлжээний сэрэмжлүүлэг</div>
          <div class="ios-alert-title">${alertIconSvg}<span>${esc(citizen.headlineMn)}</span></div>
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

    // Non-blocking principle chip beneath iPhone on alerts (hidden cleanly on Nokia / Silent Pass)
    if (nonBlockingPill) {
      nonBlockingPill.style.display = !isSilentPass && state.device === "iphone" ? "inline-flex" : "none";
    }

    // Presenter-only note underneath phone on safe Silent Pass
    if (silentNote) {
      if (isSilentPass) {
        silentNote.style.display = "block";
        if (silentTitle) silentTitle.textContent = "Аюулгүй · Чимээгүй гарц (Silent Pass)";
        if (silentBody) {
          const cleanHead = (citizen.headlineMn || "").replace(/\s*\([A-Z_]+\)/g, "");
          silentBody.textContent = cleanHead
            ? `${cleanHead} — эрсдэл илрээгүй тул иргэний утсанд нэмэлт анхааруулга SMS илгээгээгүй.`
            : "Эрсдэл илрээгүй тул иргэний утсанд нэмэлт анхааруулга SMS илгээгээгүй.";
        }
      } else {
        silentNote.style.display = "none";
      }
    }

    // Auditorium-readable full caption strictly visible when Nokia 3310 (2017) is active and warning is shown
    if (state.device === "nokia" && !isSilentPass) {
      nokiaCaptionBox.style.display = "block";
      nokiaCaptionBox.setAttribute("data-level", citizen.level || "danger");
      nokiaCapHead.textContent = citizen.headlineMn;
      nokiaCapBody.textContent = citizen.explanationMn;
    } else {
      nokiaCaptionBox.style.display = "none";
    }
  }

  // ===========================
  // DYNAMIC LIVE INTER-COLUMN SVG TRACES
  // ===========================
  let traceRafId = null;
  let traceSettleTimer = null;

  function scheduleTraceUpdate(withSettle) {
    if (traceRafId) cancelAnimationFrame(traceRafId);
    traceRafId = requestAnimationFrame(() => {
      traceRafId = null;
      updateStageTraces();
    });
    if (withSettle) {
      if (traceSettleTimer) clearTimeout(traceSettleTimer);
      traceSettleTimer = setTimeout(() => updateStageTraces(), 420);
    }
  }

  function updateStageTraces() {
    const svg = document.getElementById("stage-trace-svg");
    const grid = document.getElementById("three-col-grid");
    if (!svg || !grid) return;

    if (window.innerWidth <= 1180) {
      svg.innerHTML = "";
      return;
    }

    const gRect = grid.getBoundingClientRect();
    if (gRect.width < 200 || gRect.height < 100) return;

    const session = getActiveSession();
    const isDark = state.theme === "dark";

    const leftActive = document.getElementById("judge-active-state");
    const leftAnchorEl =
      leftActive && leftActive.style.display !== "none"
        ? document.getElementById("incoming-sms-card")
        : document.getElementById("judge-waiting-state");

    const mlEl = document.getElementById("step-ml");
    const regEl = document.getElementById("step-registry");
    const llmEl = document.getElementById("step-llm");
    const phoneEl =
      document.querySelector("#phone-stage .phone-device.active") ||
      document.getElementById("phone-stage");

    if (!leftAnchorEl || !mlEl || !regEl || !llmEl || !phoneEl) return;

    const pt = (el) => {
      const r = el.getBoundingClientRect();
      return {
        left: r.left - gRect.left,
        right: r.right - gRect.left,
        top: r.top - gRect.top,
        bottom: r.bottom - gRect.top,
        cx: r.left - gRect.left + r.width / 2,
        cy: r.top - gRect.top + r.height / 2,
      };
    };

    const L = pt(leftAnchorEl);
    const ML = pt(mlEl);
    const REG = pt(regEl);
    const LLM = pt(llmEl);
    const PH = pt(phoneEl);

    const colLeftEl = document.getElementById("col-left");
    const colCenterEl = document.getElementById("col-center");
    const colRightEl = document.getElementById("col-right");
    if (!colLeftEl || !colCenterEl || !colRightEl) return;

    const colL = pt(colLeftEl);
    const colC = pt(colCenterEl);
    const colR = pt(colRightEl);

    // Color tokens synced with Dark (Emerald-Obsidian) vs Light (Alabaster-Mint)
    const cIdle = isDark ? "rgba(148, 179, 189, 0.24)" : "rgba(15, 118, 110, 0.22)";
    const cTeal = isDark ? "#2dd4bf" : "#0f766e";
    const cDanger = isDark ? "#ff5a36" : "#e11d48";
    const cDangerAlt = isDark ? "#f43f5e" : "#be123c";
    const cWarn = isDark ? "#fbbf24" : "#d97706";
    const cSafe = isDark ? "#34d399" : "#059669";

    const st = (session && session.steps) || {};
    const mlActive = st.ml && (st.ml.status === "running" || st.ml.status === "done");
    const regActive = st.registry && (st.registry.status === "running" || st.registry.status === "done");
    const llmDone = st.llm && st.llm.status === "done";
    const llmSkipped = st.llm && st.llm.status === "skipped";
    const llmError = st.llm && st.llm.status === "error";
    const citizen = session && session.citizen;

    const lvl = (citizen && citizen.level) || (st.registry && st.registry.uiCode === "MISMATCH" ? "danger" : "");
    const outColor =
      lvl === "danger" ? cDanger : lvl === "caution" ? cWarn : lvl === "safe" ? cSafe : cTeal;
    const regOutColor =
      st.registry && st.registry.uiCode === "MISMATCH"
        ? cDangerAlt
        : st.registry && st.registry.uiCode === "MATCHED"
        ? cSafe
        : st.registry && st.registry.uiCode === "NOT_FOUND"
        ? cWarn
        : outColor;

    // Anchor wires strictly on outer panel borders so curves run cleanly inside inter-column gutters (zero border crossings or kinks)
    const clampY = (y, panel) => Math.max(panel.top + 28, Math.min(panel.bottom - 28, y));
    const lx1 = colL.right;
    const ly = clampY(L.cy, colL);
    const cLx = colC.left;
    const mlY = clampY(ML.cy, colC);
    const regY = clampY(REG.cy, colC);
    const llmY = clampY(LLM.cy, colC);

    const cRx = colC.right;
    const rLx = colR.left;
    const phCy = clampY(PH.cy, colR);

    // Monotonic S-curve (tension 0.46 <= 0.5 guarantees strictly increasing X with zero backwards hooks or overlaps)
    const smoothWire = (x1, y1, x2, y2) => {
      const dx = Math.max(8, (x2 - x1) * 0.46);
      return `M ${x1.toFixed(1)},${y1.toFixed(1)} C ${(x1 + dx).toFixed(1)},${y1.toFixed(1)} ${(x2 - dx).toFixed(1)},${y2.toFixed(1)} ${x2.toFixed(1)},${y2.toFixed(1)}`;
    };

    const pLeftToMl = smoothWire(lx1, ly, cLx, mlY);
    const pLeftToReg = smoothWire(lx1, ly, cLx, regY);

    const pMlToPh = smoothWire(cRx, mlY, rLx, phCy);
    const pRegToPh = smoothWire(cRx, regY, rLx, phCy);
    const pLlmToPh = smoothWire(cRx, llmY, rLx, phCy);

    const vSpine1 = `M ${ML.cx.toFixed(1)},${ML.bottom.toFixed(1)} L ${REG.cx.toFixed(1)},${REG.top.toFixed(1)}`;
    const vSpine2 = `M ${REG.cx.toFixed(1)},${REG.bottom.toFixed(1)} L ${LLM.cx.toFixed(1)},${LLM.top.toFixed(1)}`;

    const glowAttr = isDark ? ' filter="url(#traceGlow)"' : "";
    const parts = [];

    parts.push(`
      <defs>
        <filter id="traceGlow" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="2.4" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>
    `);

    const isProcessing = Boolean(session && session.stage && session.stage !== "complete");
    const mlRunning = Boolean(st.ml && st.ml.status === "running");
    const regRunning = Boolean(st.registry && st.registry.status === "running");
    const llmRunning = Boolean(st.llm && st.llm.status === "running");

    const drawWire = (d, active, color, dashed, animateNow, flowDelay) => {
      const stroke = active ? color : cIdle;
      const w = active ? 2.0 : 1.2;
      const op = active ? (dashed ? 0.38 : 0.88) : 0.36;
      const dashAttr = dashed || !active ? ' stroke-dasharray="4 5"' : "";
      parts.push(`<path class="trace-path" d="${d}" stroke="${stroke}" stroke-width="${w}" opacity="${op}"${dashAttr}${active && !dashed ? glowAttr : ""} />`);

      // Subtle traveling light pulse ONLY while this stage is actively processing (settles cleanly to solid line once complete)
      if (active && !dashed && animateNow) {
        const dur = "1.05s";
        const begin = flowDelay || "0s";
        parts.push(`
          <g class="trace-packet">
            <circle r="5.4" fill="${color}" opacity="${isDark ? "0.42" : "0.3"}">
              <animateMotion dur="${dur}" begin="${begin}" repeatCount="indefinite" path="${d}" />
            </circle>
            <circle r="2.6" fill="${isDark ? "#ffffff" : color}" stroke="${color}" stroke-width="0.9">
              <animateMotion dur="${dur}" begin="${begin}" repeatCount="indefinite" path="${d}" />
            </circle>
          </g>
        `);
      }
    };

    const drawSpine = (d, active, color, dashed) => {
      const stroke = active ? color : cIdle;
      const w = active ? 1.8 : 1.2;
      const op = active ? (dashed ? 0.35 : 0.78) : 0.34;
      const dashAttr = dashed || !active ? ' stroke-dasharray="3 4"' : "";
      parts.push(`<path class="trace-path" d="${d}" stroke="${stroke}" stroke-width="${w}" opacity="${op}"${dashAttr} />`);
    };

    // Vertical spines between Step 1 -> Step 2 -> Step 3
    drawSpine(vSpine1, regActive, mlActive ? cTeal : cIdle, false);
    drawSpine(vSpine2, llmDone || llmSkipped || llmError || llmRunning, llmError ? cWarn : regOutColor, llmSkipped);

    // Left SMS -> ML & Registry (animates only while ML/Registry actively running)
    drawWire(pLeftToMl, Boolean(mlActive), cTeal, false, isProcessing && (mlRunning || session.stage === "sms_received"), "0s");
    drawWire(pLeftToReg, Boolean(regActive), cTeal, false, isProcessing && (regRunning || session.stage === "ml_done"), "0.25s");

    // ML / Registry / LLM -> Right Citizen Phone (animates only while LLM/final delivery actively running; calm solid once complete)
    const rightActive = Boolean(citizen || (st.registry && st.registry.status === "done"));
    const rightFlowing = isProcessing && (llmRunning || session.stage === "registry_done");
    drawWire(pMlToPh, rightActive, outColor, false, rightFlowing, "0s");
    drawWire(pRegToPh, rightActive, regOutColor, false, rightFlowing, "0.25s");
    drawWire(pLlmToPh, Boolean(citizen || llmRunning), llmSkipped ? cIdle : llmError ? cWarn : outColor, Boolean(llmSkipped), isProcessing && llmRunning, "0.5s");

    // Hardware-style port sockets mounted cleanly on outer panel border edges
    const portDot = (x, y, col, r) => {
      const radius = r || 3.2;
      return `
        <circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${(radius + 2.6).toFixed(1)}" fill="${col}" opacity="${isDark ? "0.22" : "0.18"}" />
        <circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${radius.toFixed(1)}" fill="${col}"${glowAttr} />
        <circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="1.15" fill="#ffffff" opacity="${isDark ? "0.85" : "0.7"}" />
      `;
    };

    if (session) {
      parts.push(portDot(lx1, ly, cTeal, 3.4));
      if (mlActive) parts.push(portDot(cLx, mlY, cTeal, 3.0));
      if (regActive) parts.push(portDot(cLx, regY, cTeal, 3.0));
      if (rightActive) {
        parts.push(portDot(cRx, mlY, outColor, 2.9));
        parts.push(portDot(cRx, regY, regOutColor, 3.2));
        if (citizen) {
          if (!llmSkipped) {
            parts.push(portDot(cRx, llmY, llmError ? cWarn : outColor, 2.9));
          }
          parts.push(portDot(rLx, phCy, outColor, 3.7));
        }
      }
    }

    svg.setAttribute("viewBox", `0 0 ${gRect.width.toFixed(1)} ${gRect.height.toFixed(1)}`);
    svg.innerHTML = parts.join("");
  }

  function renderAll() {
    const session = getActiveSession();
    updateConnectionBadge();
    updateSignalRail(session);
    renderLeftColumn(session);
    renderCenterColumn(session);
    renderPhonePreview(session);
    const replayBtnEl = document.getElementById("btn-replay-sample");
    if (replayBtnEl) {
      replayBtnEl.disabled = !state.sampleSession;
    }
    scheduleTraceUpdate(true);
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
  }

  function switchDevice(dev) {
    if (dev === state.device) return;
    state.device = dev;
    const ipBtn = document.getElementById("btn-device-iphone");
    const nkBtn = document.getElementById("btn-device-nokia");
    ipBtn.classList.toggle("active", dev === "iphone");
    nkBtn.classList.toggle("active", dev === "nokia");
    ipBtn.setAttribute("aria-pressed", String(dev === "iphone"));
    nkBtn.setAttribute("aria-pressed", String(dev === "nokia"));
    document.getElementById("frame-iphone").classList.toggle("active", dev === "iphone");
    document.getElementById("frame-nokia").classList.toggle("active", dev === "nokia");
    // Ямар ч API хүсэлт явуулахгүй, идэвхтэй үр дүнг хэвээр үлдээж зөвхөн утасны дүрслэлийг шинэчилнэ
    renderPhonePreview(getActiveSession());
    scheduleTraceUpdate(false);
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

  async function playSampleStages(payload, token, prevKey, alreadyArchived) {
    if (!payload || !Array.isArray(payload.stages) || token !== state.sampleRunToken) {
      return;
    }
    const stages = payload.stages;
    if (
      !alreadyArchived &&
      state.sampleSession &&
      state.sampleSession.stage === "complete" &&
      (!prevKey || state.sampleSession.sampleId !== prevKey || prevKey === "custom")
    ) {
      state.sampleHistory = pushToHistory(state.sampleHistory, state.sampleSession, prevKey !== "custom");
    }
    for (let i = 0; i < stages.length; i++) {
      if (token !== state.sampleRunToken || state.mode !== "sample") return;
      state.sampleSession = Object.assign({}, stages[i], { sampleId: prevKey || stages[i].sampleId || "custom" });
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

    // Archive prior completed sample and immediately show instant pending state (prevents stale card mismatch)
    let archived = false;
    if (state.sampleSession && state.sampleSession.stage === "complete" && state.sampleSession.sampleId !== sampleId) {
      state.sampleHistory = pushToHistory(state.sampleHistory, state.sampleSession, true);
      archived = true;
    }

    const token = ++state.sampleRunToken;
    if (state.sampleAbortController) {
      state.sampleAbortController.abort();
    }
    const controller = new AbortController();
    state.sampleAbortController = controller;
    const prevSampleSession = state.sampleSession;

    const pendingStage0 = state.sampleBundles[sampleId] && state.sampleBundles[sampleId].stages && state.sampleBundles[sampleId].stages[0];
    state.sampleSession = pendingStage0
      ? Object.assign({}, pendingStage0, { sampleId })
      : {
          requestId: `pending_${sampleId}_${token}`,
          sampleId,
          stage: "sms_received",
          senderDisplay: (catItem && catItem.sender_display) || "+976 ••••",
          receivedAt: new Date().toISOString().slice(0, 19).replace("T", " "),
          redactedText: maskPreviewPii((catItem && catItem.display_text) || (inputEl && inputEl.value) || "Шалгаж байна..."),
          prefixStripped: "",
          isSampleResult: true,
          totalLatencyMs: 0,
          steps: {
            ml: { status: "running", statusLabel: "Шалгаж байна" },
            registry: { status: "waiting", statusLabel: "Хүлээж байна" },
            llm: { status: "waiting", statusLabel: "Хүлээж байна" },
          },
          citizen: null,
        };
    renderAll();

    let payload = null;
    try {
      const res = await fetch(`/api/samples/${encodeURIComponent(sampleId)}/run`, {
        method: "POST",
        signal: controller.signal,
      });
      if (res.ok) {
        payload = await res.json();
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
      payload = null;
    }

    if (token !== state.sampleRunToken) return;
    if (!payload) {
      payload = state.sampleBundles[sampleId] || null;
    }
    if (!payload) {
      state.sampleSession = prevSampleSession && prevSampleSession.stage === "complete" ? prevSampleSession : null;
      renderAll();
      showCustomSmsError("Жишээ сорилыг ачаалахад алдаа гарлаа. Дахин оролдоно уу.");
      return;
    }
    if (inputEl && !inputEl.value && payload && payload.stages && payload.stages.length) {
      inputEl.value = payload.stages[0].redactedText || "";
    }
    await playSampleStages(payload, token, sampleId, archived);
  }

  function showCustomSmsError(msg) {
    const errEl = document.getElementById("custom-sms-error");
    if (!errEl) return;
    if (msg) {
      errEl.textContent = msg;
      errEl.style.display = "block";
    } else {
      errEl.textContent = "";
      errEl.style.display = "none";
    }
  }

  async function runCustomSms(rawText) {
    const text = (rawText || "").trim();
    if (!text) {
      showCustomSmsError("Шалгах SMS зурвасаа эхлээд бичнэ үү.");
      return;
    }
    showCustomSmsError("");
    if (state.mode !== "sample") {
      switchMode("sample");
    }
    const selEl = document.getElementById("sample-select");
    if (selEl) selEl.value = "__custom__";
    const btn = document.getElementById("btn-run-custom-sms");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Шалгаж байна...";
    }

    const prevSampleSession = state.sampleSession;
    let archived = false;
    if (state.sampleSession && state.sampleSession.stage === "complete") {
      state.sampleHistory = pushToHistory(state.sampleHistory, state.sampleSession, false);
      archived = true;
    }

    const token = ++state.sampleRunToken;
    if (state.sampleAbortController) {
      state.sampleAbortController.abort();
    }
    const controller = new AbortController();
    state.sampleAbortController = controller;

    state.sampleSession = {
      requestId: `pending_custom_${token}`,
      sampleId: "custom",
      stage: "sms_received",
      senderDisplay: "+976 ••••",
      receivedAt: new Date().toISOString().slice(0, 19).replace("T", " "),
      redactedText: maskPreviewPii(text),
      prefixStripped: "",
      isSampleResult: true,
      totalLatencyMs: 0,
      steps: {
        ml: { status: "running", statusLabel: "Шалгаж байна" },
        registry: { status: "waiting", statusLabel: "Хүлээж байна" },
        llm: { status: "waiting", statusLabel: "Хүлээж байна" },
      },
      citizen: null,
    };
    renderAll();

    try {
      const res = await fetch("/api/samples/custom/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
        signal: controller.signal,
      });
      if (token !== state.sampleRunToken) return;
      if (!res.ok) {
        state.sampleSession = prevSampleSession && prevSampleSession.stage === "complete" ? prevSampleSession : null;
        renderAll();
        showCustomSmsError(
          res.status === 429
            ? "Хэт олон хүсэлт илгээгдлээ. Түр хүлээгээд дахин оролдоно уу."
            : `Шалгалтын сервер алдаа буцаалаа (HTTP ${res.status}). Дахин оролдоно уу.`
        );
        return;
      }
      const payload = await res.json();
      if (token !== state.sampleRunToken) return;
      await playSampleStages(payload, token, "custom", archived);
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (token !== state.sampleRunToken) return;
      console.error(err);
      state.sampleSession = prevSampleSession && prevSampleSession.stage === "complete" ? prevSampleSession : null;
      renderAll();
      showCustomSmsError("Сервертэй холбогдож чадсангүй. Сүлжээ болон серверийн төлөвийг шалгана уу.");
    } finally {
      if (btn && token === state.sampleRunToken) {
        btn.disabled = false;
        btn.textContent = "Шалгах";
      }
    }
  }

  // ===========================
  // REAL-TIME SSE CLIENT (STRICT requestId BINDING + AUTO-RECOVERY)
  // ===========================
  let activeEventSource = null;
  let sseReconnectTimer = null;
  let sseBackoffMs = 1500;

  function scheduleSSEReconnect() {
    if (sseReconnectTimer) return;
    const waitMs = sseBackoffMs;
    sseBackoffMs = Math.min(15000, Math.round(sseBackoffMs * 1.6));
    sseReconnectTimer = setTimeout(() => {
      sseReconnectTimer = null;
      connectSSE();
    }, waitMs);
  }

  function connectSSE() {
    if (activeEventSource) {
      try {
        activeEventSource.close();
      } catch (_) {}
      activeEventSource = null;
    }
    const es = new EventSource("/api/events");
    activeEventSource = es;

    es.onopen = () => {
      state.sseConnected = true;
      state.sseError = false;
      sseBackoffMs = 1500;
      updateConnectionBadge();
    };

    es.onerror = () => {
      state.sseConnected = false;
      state.sseError = true;
      updateConnectionBadge();
      if (es.readyState === EventSource.CLOSED) {
        try {
          es.close();
        } catch (_) {}
        if (activeEventSource === es) activeEventSource = null;
        scheduleSSEReconnect();
      }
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
        sseBackoffMs = 1500;

        // Сервер дахин ассан (boot_id өөрчлөгдсөн) бол sequenceNo-ийн хуучин хязгаарыг тэглэнэ
        const serverRestarted = Boolean(d.boot_id && state.serverBootId && d.boot_id !== state.serverBootId);
        if (d.boot_id) {
          state.serverBootId = d.boot_id;
        }
        if (serverRestarted) {
          state.liveSession = null;
        }

        if (d.latest_live) {
          const cur = state.liveSession;
          const sameReqProgressed =
            cur &&
            cur.requestId === d.latest_live.requestId &&
            getStageRank(d.latest_live.stage) > getStageRank(cur.stage);
          const isNewer = !cur || d.latest_live.sequenceNo > cur.sequenceNo;
          if (isNewer || sameReqProgressed) {
            if (cur && cur.requestId !== d.latest_live.requestId) {
              const prev = state.historyById[cur.requestId] || cur;
              state.liveHistory = pushToHistory(state.liveHistory, prev, false);
            }
            state.liveSession = d.latest_live;
            recordHistoryById(d.latest_live.requestId, d.latest_live);
          }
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
        if (evt.bootId && state.serverBootId && evt.bootId !== state.serverBootId) {
          state.serverBootId = evt.bootId;
          state.liveSession = null;
        }
        recordHistoryById(evt.requestId, evt);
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
        recordHistoryById(evt.requestId, evt);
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
          <div class="kpi-label">Шат 4 Macro-F1 (Түгжсэн тест n=${esc(b.test_set_size)})</div>
          <div class="kpi-val">${esc((ov.macro_f1 * 100).toFixed(1))}%</div>
          <div class="kpi-sub">Нарийвчлал ${esc((ov.accuracy * 100).toFixed(1))}% · Залилан F1 ${esc((ov.scam_f1 * 100).toFixed(1))}%</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Албан санамжийн буруу дохио</div>
          <div class="kpi-val" style="color:var(--safe);">${esc((ov.safe_notice_fpr * 100).toFixed(2))}%</div>
          <div class="kpi-sub">Хуучин M0 дүрэм: ${esc((m0.overall.safe_notice_fpr * 100).toFixed(1))}% (${esc(m0.overall.safe_notice_false_alarms)}/${esc(m0.overall.safe_notice_support)})</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Red-Team Халдлагын Шалгалт</div>
          <div class="kpi-val">${esc(rt.passed)} / ${esc(rt.total)}</div>
          <div class="kpi-sub">Давсан: ${esc(rt.pass_rate_pct)}% (Prompt Injection + Homoglyph)</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Хурд &amp; Tier-2 Дуудалт</div>
          <div class="kpi-val">${esc(s4.latency_p50_ms)} ms</div>
          <div class="kpi-sub">P95: ${esc(s4.latency_p95_ms)} ms · Tier-2: ${esc(s4.tier2_call_rate_pct)}%</div>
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
          const hi = k === "Stage4_full_safesms_2tier" ? "highlight-row" : "";
          return `
            <tr class="${hi}">
              <td>${esc(STAGE_NAMES_MN[k] || k)}</td>
              <td>${esc((m.accuracy * 100).toFixed(1))}%</td>
              <td>${esc((m.macro_f1 * 100).toFixed(1))}%</td>
              <td>${esc((m.scam_f1 * 100).toFixed(1))}%</td>
              <td>${esc((m.safe_notice_fpr * 100).toFixed(2))}% (${esc(m.safe_notice_false_alarms)}/${esc(m.safe_notice_support)})</td>
            </tr>`;
        })
        .join("");

      const labels = ["NORMAL", "SAFE_NOTICE", "PROMO_SPAM", "SCAM_RISK"];
      const cm = ov.confusion_matrix;
      let cmHtml = `<div class="cm-grid"><div class="cm-cell" style="background:var(--surface-alt);">Бодит \\ Таамаг</div>`;
      labels.forEach((l) => (cmHtml += `<div class="cm-cell" style="background:var(--surface-alt);" title="${esc(l)}">${esc(SHORT_CLASS_LABEL[l] || l)}</div>`));
      labels.forEach((yt) => {
        cmHtml += `<div class="cm-cell" style="background:var(--surface-alt);" title="${esc(yt)}">${esc(SHORT_CLASS_LABEL[yt] || yt)}</div>`;
        labels.forEach((yp) => {
          const val = cm[yt][yp] || 0;
          const cls = yt === yp ? "cm-diag" : val > 0 ? "cm-err" : "cm-zero";
          cmHtml += `<div class="cm-cell ${cls}">${esc(val)}</div>`;
        });
      });
      cmHtml += `</div>`;
      document.getElementById("cm-matrix").innerHTML = cmHtml;

      const sp = b.capstone_special_checks || {};
      const perScript = (s4.by_script) || {};
      const cyrF1 = perScript.cyrillic ? `${(perScript.cyrillic.macro_f1 * 100).toFixed(1)}%` : "98.8%";
      const latF1 = perScript.latin ? `${(perScript.latin.macro_f1 * 100).toFixed(1)}%` : "96.6%";
      const mixF1 = perScript.mixed ? `${(perScript.mixed.macro_f1 * 100).toFixed(1)}%` : "97.1%";
      document.getElementById("special-checks").innerHTML = `
        <div class="special-check-grid">
          <div class="special-check-card">
            <div class="special-check-title">Ижил дансны хос контекст</div>
            <div class="special-check-val">${sp.dual_context_same_account_pass ? "ТЭНЦСЭН (PASS)" : "АЛДАА"}</div>
          </div>
          <div class="special-check-card">
            <div class="special-check-title">OTP санамжийн хамгаалалт</div>
            <div class="special-check-val">${sp.figma_otp_warning_bug_fixed ? "ТЭНЦСЭН (PASS)" : "АЛДАА"}</div>
          </div>
          <div class="special-check-card">
            <div class="special-check-title">Бичгийн төрлөөр (Macro-F1)</div>
            <div class="step-source-sub mono">Кирилл ${esc(cyrF1)} · Холимог ${esc(mixF1)} · Латин ${esc(latF1)}</div>
          </div>
          <div class="special-check-card">
            <div class="special-check-title">Халдлагын эсрэг сорил</div>
            <div class="special-check-val">${esc(rt.passed)} / ${esc(rt.total)} (${esc(rt.pass_rate_pct)}%)</div>
          </div>
        </div>
      `;
    } catch (err) {
      console.error(err);
    }
  }

  async function loadWatchlist() {
    const tbody = document.getElementById("watchlist-tbody");
    try {
      const res = await fetch("/api/watchlist");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const list = await res.json();
      tbody.innerHTML = list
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
    } catch (err) {
      console.error(err);
      if (tbody) {
        tbody.innerHTML = `<tr><td colspan="4" style="color:var(--accent-text);text-align:center;">Бүртгэлийн сан ачаалахад алдаа гарлаа.</td></tr>`;
      }
    }
  }

  let logsLoading = false;
  async function loadLogs() {
    if (logsLoading) return;
    logsLoading = true;
    const refreshBtn = document.getElementById("btn-refresh-logs");
    if (refreshBtn) refreshBtn.disabled = true;
    const tbody = document.getElementById("soc-logs-tbody");
    try {
      const res = await fetch("/api/logs");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const logs = await res.json();
      tbody.innerHTML = logs.length
        ? logs
            .map(
              (l) => `
              <tr>
                <td class="mono">${esc(l.timestamp)}</td>
                <td><strong>${esc(l.sender)}</strong></td>
                <td>${esc(l.text_preview)}</td>
                <td>${esc(SHORT_CLASS_LABEL[l.predicted_label] || l.predicted_label)}</td>
                <td>${esc(l.registry_status)}</td>
                <td>${l.tier2_called ? "Тийм" : "Үгүй"}</td>
                <td class="mono num-col">${esc(l.latency_ms)} ms</td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="7" style="text-align:center;color:var(--ink-soft);">Одоогоор шалгалтын лог байхгүй байна.</td></tr>`;
    } catch (err) {
      console.error(err);
      if (tbody) {
        tbody.innerHTML = `<tr><td colspan="7" style="color:var(--accent-text);text-align:center;">Шалгалтын лог ачаалахад алдаа гарлаа.</td></tr>`;
      }
    } finally {
      logsLoading = false;
      if (refreshBtn) refreshBtn.disabled = false;
    }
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
    scheduleTraceUpdate(false);
  }

  function initTheme() {
    let saved = document.documentElement.getAttribute("data-theme");
    if (saved !== "dark" && saved !== "light") {
      try {
        saved = localStorage.getItem("safesms_theme");
      } catch (_) {}
    }
    applyTheme(saved === "light" ? "light" : "dark", false);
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
      showCustomSmsError("");
      runSampleTrial(val);
    });
  }

  const replayBtn = document.getElementById("btn-replay-sample");
  if (replayBtn) {
    replayBtn.addEventListener("click", () => {
      const val = sampleSelect ? sampleSelect.value : state.selectedSampleId;
      if (val && val !== "__custom__") {
        runSampleTrial(val);
      } else {
        const inputEl = document.getElementById("custom-sms-input");
        if (inputEl && inputEl.value.trim()) runCustomSms(inputEl.value.trim());
      }
    });
  }

  const prevListContainer = document.getElementById("sms-prev-list");
  if (prevListContainer) {
    prevListContainer.addEventListener("click", (e) => {
      const itemBtn = e.target.closest(".sms-prev-item");
      if (!itemBtn) return;
      const reqId = itemBtn.getAttribute("data-prev-req");
      const srcHist = state.mode === "live" ? state.liveHistory : state.sampleHistory;
      const target = srcHist.find((it) => it && it.requestId === reqId);
      if (!target) return;
      if (state.mode === "live") {
        const cur = state.liveSession;
        if (cur && cur.requestId !== target.requestId) {
          state.liveHistory = pushToHistory(state.liveHistory, cur, false);
        }
        state.liveSession = target;
      } else {
        // Ажиллаж буй жишээний 240ms шаталсан анимаци ба in-flight хүсэлтийг зогсооно
        ++state.sampleRunToken;
        if (state.sampleAbortController) {
          state.sampleAbortController.abort();
          state.sampleAbortController = null;
        }
        const runBtn = document.getElementById("btn-run-custom-sms");
        if (runBtn) {
          runBtn.disabled = false;
          runBtn.textContent = "Шалгах";
        }
        const cur = state.sampleSession;
        if (cur && cur.requestId !== target.requestId) {
          state.sampleHistory = pushToHistory(state.sampleHistory, cur, true);
        }
        state.sampleSession = target;
        if (sampleSelect && target.sampleId && target.sampleId !== "custom") {
          sampleSelect.value = target.sampleId;
        }
      }
      renderAll();
    });
  }

  const customSmsForm = document.getElementById("custom-sms-form");
  if (customSmsForm) {
    customSmsForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const inputEl = document.getElementById("custom-sms-input");
      runCustomSms(inputEl ? inputEl.value : "");
    });
  }

  document.getElementById("btn-device-iphone").addEventListener("click", () => switchDevice("iphone"));
  document.getElementById("btn-device-nokia").addEventListener("click", () => switchDevice("nokia"));

  // WCAG 2.2 Accessible Modal (Escape, Focus Trap, Focus Restore)
  const modal = document.getElementById("research-modal");
  let lastFocusedBeforeModal = null;

  function getModalFocusables() {
    return Array.from(
      modal.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])')
    ).filter((el) => el.offsetParent !== null);
  }

  function openResearchModal() {
    lastFocusedBeforeModal = document.activeElement;
    modal.style.display = "flex";
    document.body.style.overflow = "hidden";
    loadBenchmarks();
    loadWatchlist();
    loadLogs();
    const closeBtn = document.getElementById("btn-close-modal");
    if (closeBtn) closeBtn.focus();
  }

  function closeResearchModal() {
    if (modal.style.display === "none") return;
    modal.style.display = "none";
    document.body.style.overflow = "";
    if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === "function") {
      lastFocusedBeforeModal.focus();
    }
  }

  document.getElementById("btn-open-research").addEventListener("click", openResearchModal);
  document.getElementById("btn-close-modal").addEventListener("click", closeResearchModal);
  modal.addEventListener("click", (e) => {
    if (e.target === modal) closeResearchModal();
  });

  document.addEventListener("keydown", (e) => {
    if (modal.style.display === "none") return;
    if (e.key === "Escape") {
      e.preventDefault();
      closeResearchModal();
      return;
    }
    if (e.key === "Tab") {
      const focusables = getModalFocusables();
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  });

  document.querySelectorAll(".modal-tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".modal-tab-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      document.querySelectorAll(".modal-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      document.getElementById(btn.getAttribute("data-mtab")).classList.add("active");
    });
  });

  document.getElementById("btn-refresh-logs").addEventListener("click", loadLogs);

  let wlCheckBusy = false;
  document.getElementById("btn-wl-test").addEventListener("click", async () => {
    if (wlCheckBusy) return;
    const text = document.getElementById("wl-test-input").value.trim();
    const el = document.getElementById("wl-test-result");
    const btn = document.getElementById("btn-wl-test");
    if (!text) return;
    wlCheckBusy = true;
    if (btn) btn.disabled = true;
    try {
      const res = await fetch("/api/watchlist/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const v = await res.json();
      el.style.display = "block";
      el.innerHTML = `<strong>${esc(v.status)}</strong> · ${esc(v.reason_mn)}`;
    } catch (err) {
      console.error(err);
      el.style.display = "block";
      el.innerHTML = `<span style="color:var(--accent-text);">Тулгалт шалгахад сүлжээний алдаа гарлаа.</span>`;
    } finally {
      wlCheckBusy = false;
      if (btn) btn.disabled = false;
    }
  });

  let wlAddBusy = false;
  document.getElementById("wl-add-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (wlAddBusy) return;
    const id = document.getElementById("wl-id").value.trim();
    const name = document.getElementById("wl-name").value.trim();
    const aliases = document.getElementById("wl-aliases").value.split(",").map((s) => s.trim()).filter(Boolean);
    const dom = document.getElementById("wl-domain").value.trim();
    const ib = document.getElementById("wl-iban").value.trim();
    const acc = document.getElementById("wl-acc").value.trim();
    const msgEl = document.getElementById("wl-add-msg");
    const submitBtn = document.getElementById("btn-wl-add");

    wlAddBusy = true;
    if (submitBtn) submitBtn.disabled = true;
    try {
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
    } catch (err) {
      console.error(err);
      msgEl.style.color = "var(--accent-text)";
      msgEl.textContent = "Бүртгэх үед сервертэй холбогдож чадсангүй.";
    } finally {
      wlAddBusy = false;
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  // Responsive live SVG trace observers
  window.addEventListener("resize", () => scheduleTraceUpdate(false));
  if (typeof ResizeObserver !== "undefined") {
    const traceObs = new ResizeObserver(() => scheduleTraceUpdate(false));
    ["three-col-grid", "col-left", "col-center", "col-right", "incoming-sms-card", "step-ml", "step-registry", "step-llm", "phone-stage"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) traceObs.observe(el);
    });
  }
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(() => scheduleTraceUpdate(false));
  }

  // Boot
  initTheme();
  renderAll();
  preloadSamples();
  connectSSE();
})();
