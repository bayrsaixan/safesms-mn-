"""Standalone chat. Never reuse a chat credential for automatic SMS inspection."""
import json
import os
import re
import urllib.error
import urllib.request

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field


class ChatTurn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    question: str = Field(min_length=1, max_length=1800)
    answer: str = Field(min_length=1, max_length=3500)


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    message: str = Field(min_length=1, max_length=1800)
    history: list[ChatTurn] = Field(default_factory=list, max_length=5)


def chat_enabled():
    return bool(os.getenv("GEMINI_API_KEY", "").strip())


def generate_reply(body: ChatRequest) -> str:
    key = os.getenv("GEMINI_API_KEY", "").strip()
    model = os.getenv("SAFESMS_GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
    if not key or not re.fullmatch(r"gemini-[a-z0-9.-]{1,64}", model):
        raise HTTPException(503, "Чат одоогоор идэвхгүй байна.")
    contents = []
    for turn in body.history:
        contents.append({"role": "user", "parts": [{"text": turn.question}]})
        contents.append({"role": "model", "parts": [{"text": turn.answer}]})
    contents.append({"role": "user", "parts": [{"text": body.message}]})
    payload = {
        "systemInstruction": {"parts": [{"text": (
            "Чи SafeSMS сайтын Gemini AI туслах. Латинаар бичсэн монгол асуултад "
            "монгол кириллээр, бусад үед асуусан хэлээр товч, ойлгомжтой хариул. "
            "Энгийн текст ашигла. Нууц үг, нэг удаагийн код, дансны дугаар бүү нэх. "
            "Сайтын SMS, бүртгэл, хэрэглэгчийн төхөөрөмжид хандах эрхгүй."
        )}]},
        "contents": contents,
        "generationConfig": {"maxOutputTokens": 1200},
    }
    req = urllib.request.Request(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        data=json.dumps(payload, ensure_ascii=False).encode(),
        headers={"Content-Type": "application/json", "x-goog-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as response:
            parts = json.load(response)["candidates"][0]["content"]["parts"]
        reply = "".join(p.get("text", "") for p in parts if not p.get("thought")).strip()
        if reply:
            return reply
    except urllib.error.HTTPError as err:
        if err.code == 429:
            raise HTTPException(429, "Gemini-ийн хязгаарт хүрлээ. Дараа дахин оролдоорой.") from None
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError):
        pass
    raise HTTPException(502, "Gemini-ээс хариу авч чадсангүй. Дахин оролдоорой.")
