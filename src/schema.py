from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator

LABELS: List[str] = ["NORMAL", "SAFE_NOTICE", "PROMO_SPAM", "SCAM_RISK"]

LabelType = Literal["NORMAL", "SAFE_NOTICE", "PROMO_SPAM", "SCAM_RISK"]
ChannelType = Literal["SIM-box / Bulk", "Гадаад SMPP", "Банкны A2P", "P2P Opt-in"]
ActionType = Literal["SAFE", "SHADOW_LOG", "WARNING_SMS"]


class SMSRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000, description="Шалгах SMS зурвасын эх текст")
    channel: str = Field(default="SIM-box / Bulk", max_length=64, description="Дамжуулах суваг")
    sender: str = Field(default="+976 8841-xxxx", max_length=64, description="Илгээгчийн дугаар эсвэл Sender ID")

    @field_validator("text")
    @classmethod
    def text_not_blank(cls, v: str) -> str:
        if not (v or "").strip():
            raise ValueError("Зурвасын текст хоосон байж болохгүй")
        return v


class EntityExtraction(BaseModel):
    raw_text: str
    normalized_text: str
    masked_text: str
    ibans: List[str] = Field(default_factory=list)
    valid_iban_flags: Dict[str, bool] = Field(default_factory=dict)
    accounts: List[str] = Field(default_factory=list)
    phones: List[str] = Field(default_factory=list)
    urls: List[str] = Field(default_factory=list)
    otps: List[str] = Field(default_factory=list)
    amounts: List[str] = Field(default_factory=list)
    mixed_script_repaired: bool = False
    homoglyph_digits_repaired: bool = False
    has_prompt_injection_pattern: bool = False
    latency_ms: float = 0.0


class MLPrediction(BaseModel):
    predicted_label: LabelType
    probabilities: Dict[str, float]
    scam_score: float
    safe_notice_score: float
    top_features: List[Dict[str, Any]] = Field(default_factory=list)
    old_keyword_flagged: bool = False
    old_keyword_reason: str = ""
    routing_to_tier2: bool = False
    routing_reason: str = ""
    latency_ms: float = 0.0


class Tier2Analysis(BaseModel):
    called: bool = False
    mode: Literal["skipped", "live_llm", "offline_semantic_fallback"] = "skipped"
    claimed_org_id: str = "PERSONAL_OR_NONE"
    intent: str = "OTHER"
    is_protective_warning: bool = False
    prompt_injection_detected: bool = False
    reason_mn: str = ""
    xml_escaped_preview: str = ""
    latency_ms: float = 0.0


class RegistryVerdict(BaseModel):
    status: Literal[
        "MATCHED",
        "MISMATCH_ALERT",
        "PERSONAL_NO_ORG",
        "UNREGISTERED_ORG_SHADOW",
        "OFFICIAL_CLAIM_NO_ORG_SHADOW",
    ]
    matched_org_id: Optional[str] = None
    matched_org_name: Optional[str] = None
    official_accounts: List[str] = Field(default_factory=list)
    reason_mn: str = ""


class PipelineResponse(BaseModel):
    channel: str
    sender: str
    entities: EntityExtraction
    ml: MLPrediction
    tier2: Tier2Analysis
    registry: RegistryVerdict
    final_action: ActionType
    warning_sms_text: Optional[str] = None
    total_latency_ms: float = 0.0
    delivery_delay_ms: int = 0
