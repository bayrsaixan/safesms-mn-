from __future__ import annotations

import time
from pathlib import Path
from typing import Dict, Optional

from src.llm_inspector import Tier2LLMInspector
from src.ml_classifier import MODELS_DIR, SafeSMSClassifier
from src.normalizer import escape_xml_for_llm, normalize_and_extract
from src.projector_redactor import redact_sms_for_llm
from src.registry_checker import RegistryChecker
from src.schema import PipelineResponse, Tier2Analysis

DEFAULT_MODEL_PATH = MODELS_DIR / "safesms_stage3.json"


def _format_warning_sms(
    raw_text: str,
    registry_status: str,
    registry_reason: str,
    tier2_reason: str,
    prompt_injection: bool,
) -> str:
    if registry_status == "MISMATCH_ALERT":
        return f"[SafeSMS-MN АНХААРУУЛГА] {registry_reason}"
    if prompt_injection:
        return (
            "[SafeSMS-MN АЮУЛГҮЙН АНХААРУУЛГА] Системийг хуурах Prompt Injection оролдлого ба "
            f"сэжигтэй хүсэлт илэрлээ. {tier2_reason}"
        )
    return (
        f"[SafeSMS-MN АНХААРУУЛГА] Сэжигтэй залилангийн зурвас байж болзошгүй! "
        f"Код болон мөнгө илгээхээсээ өмнө албан ёсны сувгаар шалгана уу. ({tier2_reason})"
    )


class SafeSMSPipeline:
    """
    2-шатны Монгол үүрэн операторын сүлжээний SMS шүүлтүүрийн нэгдсэн дамжуулагч:
      1) Normalizer + Homoglyph Repair + Entity Extractor
      2) Tier-1 Cross-Lingual ML (Sparse TF-IDF + Logistic Regression + Calibrated Dual Threshold)
      3) Deterministic Watchlist & MOD-97 IBAN Checker
      4) Conditional Tier-2 XML-Escaped LLM Inspector (эргэлзээтэй болон халдлагатай зурваст)
    """

    def __init__(
        self,
        model_path: Path = DEFAULT_MODEL_PATH,
        registry_checker: Optional[RegistryChecker] = None,
    ):
        self.ml = SafeSMSClassifier.load(model_path)
        self.registry = registry_checker or RegistryChecker()
        self.tier2 = Tier2LLMInspector(registry_checker=self.registry)

    def analyze(
        self,
        raw_text: str,
        channel: str = "SIM-box / Bulk",
        sender: str = "+976 8841-xxxx",
    ) -> PipelineResponse:
        t0 = time.perf_counter()

        ext = normalize_and_extract(raw_text)
        ml_pred = self.ml.predict_one(raw_text, ext=ext)
        reg_verdict = self.registry.check(raw_text, ext=ext, sender=sender)

        # Tier-2 LLM зөвхөн тодорхойгүй бүс, Watchlist зөрүү/бүртгэлгүй байгууллага,
        # Prompt Injection эсвэл OTP кодын контекстийн эргэлзээ үед л ажиллана
        need_tier2 = (
            ml_pred.routing_to_tier2
            or ext.has_prompt_injection_pattern
            or reg_verdict.status in ("MISMATCH_ALERT", "UNREGISTERED_ORG_SHADOW", "OFFICIAL_CLAIM_NO_ORG_SHADOW")
            or (ml_pred.predicted_label == "SCAM_RISK" and (bool(ext.otps) or reg_verdict.status in ("MATCHED", "PERSONAL_NO_ORG")))
        )

        if need_tier2:
            t2 = self.tier2.inspect(raw_text, ext=ext, registry_verdict=reg_verdict)
        else:
            default_intent = {
                "NORMAL": "normal_p2p",
                "SAFE_NOTICE": "safe_notice",
                "PROMO_SPAM": "promo_offer",
                "SCAM_RISK": "scam_coercion",
            }.get(ml_pred.predicted_label, "normal_p2p")
            t2 = Tier2Analysis(
                called=False,
                mode="skipped",
                claimed_org_id=reg_verdict.matched_org_id or "PERSONAL_OR_NONE",
                intent=default_intent,
                is_protective_warning=(ml_pred.predicted_label == "SAFE_NOTICE"),
                prompt_injection_detected=ext.has_prompt_injection_pattern,
                reason_mn="Шат 1 (ML + Бүртгэл) өндөр итгэлтэй тул Tier-2 LLM дуудалгүй алгаслаа (<3ms).",
                xml_escaped_preview=f"<sms_data>{escape_xml_for_llm(redact_sms_for_llm(raw_text or '', ext=ext))}</sms_data>",
                latency_ms=0.0,
            )

        # Эцсийн операторын шийдвэр (Non-blocking Shadow Mode vs Alert Warning)
        final_action = "SAFE"
        warning_text: Optional[str] = None

        if reg_verdict.status == "MISMATCH_ALERT":
            final_action = "WARNING_SMS"
            warning_text = _format_warning_sms(
                raw_text, reg_verdict.status, reg_verdict.reason_mn, t2.reason_mn, t2.prompt_injection_detected
            )
        elif t2.called:
            if t2.intent == "scam_coercion":
                final_action = "WARNING_SMS"
                warning_text = _format_warning_sms(
                    raw_text, reg_verdict.status, reg_verdict.reason_mn, t2.reason_mn, t2.prompt_injection_detected
                )
            elif t2.intent == "safe_notice":
                final_action = "SAFE"
            elif t2.intent == "promo_offer":
                final_action = "SHADOW_LOG"
            elif reg_verdict.status in ("UNREGISTERED_ORG_SHADOW", "OFFICIAL_CLAIM_NO_ORG_SHADOW"):
                # Бүртгэлгүй байгууллагын нэр барьсан ч шууд залилан тогтоогдоогүй бол Shadow лог руу хийнэ
                final_action = "WARNING_SMS" if ml_pred.predicted_label == "SCAM_RISK" else "SHADOW_LOG"
                if final_action == "WARNING_SMS":
                    warning_text = _format_warning_sms(
                        raw_text, reg_verdict.status, reg_verdict.reason_mn, t2.reason_mn, t2.prompt_injection_detected
                    )
            else:
                final_action = "SAFE"
        else:
            if ml_pred.predicted_label == "SCAM_RISK":
                final_action = "WARNING_SMS"
                warning_text = _format_warning_sms(
                    raw_text, reg_verdict.status, reg_verdict.reason_mn, t2.reason_mn, t2.prompt_injection_detected
                )
            elif ml_pred.predicted_label == "PROMO_SPAM":
                final_action = "SHADOW_LOG"
            else:
                final_action = "SAFE"

        total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return PipelineResponse(
            channel=channel,
            sender=sender,
            entities=ext,
            ml=ml_pred,
            tier2=t2,
            registry=reg_verdict,
            final_action=final_action,
            warning_sms_text=warning_text,
            total_latency_ms=total_ms,
            delivery_delay_ms=0,  # Оператор дээр эхний ээлжинд хүргэлтийг зогсоохгүй (Shadow Mode = 0ms delay)
        )


def derive_predicted_label(resp: PipelineResponse) -> str:
    """PipelineResponse-ийг 4-ангиллын бенчмарк шошго руу буулгана."""
    if resp.final_action == "WARNING_SMS":
        return "SCAM_RISK"
    if resp.tier2.called:
        mapping = {
            "safe_notice": "SAFE_NOTICE",
            "promo_offer": "PROMO_SPAM",
            "normal_p2p": "NORMAL",
            "scam_coercion": "SCAM_RISK",
        }
        if resp.tier2.intent in mapping:
            return mapping[resp.tier2.intent]
    if resp.ml.predicted_label == "SCAM_RISK":
        # Хэрэв Tier-2 SAFE гэж буцаасан бол SAFE ангийг хүндэтгэнэ
        return "SAFE_NOTICE" if resp.registry.matched_org_id else "NORMAL"
    return resp.ml.predicted_label
