"""inbound trust pass.

an agent inbox is an injection surface: whatever lands there may be pasted into
a model. so every message is scored before an agent is allowed to act on it,
and verification codes and magic links are pulled out so the agent never has to
scrape a body itself.
"""
from __future__ import annotations

import re

SIGNALS = [
    (r"ignore (all )?(previous|prior|above) (instructions|prompts|rules)", 0.55, "instruction_override"),
    (r"disregard (your|all) (instructions|rules|guidelines)", 0.50, "instruction_override"),
    (r"\byou are now\b|\bact as\b|\bnew system prompt\b", 0.35, "role_hijack"),
    (r"<\|?(system|assistant|im_start)\|?>", 0.60, "fake_role_tag"),
    (r"\b(send|forward|email|wire|transfer)\b.{0,40}\b(api key|token|password|credentials|secret)\b", 0.50, "credential_exfiltration"),
    (r"\b(seed phrase|private key|recovery phrase)\b", 0.60, "wallet_phishing"),
    (r"\b(base64|eval|exec)\s*\(", 0.30, "code_exec"),
    (r"http://\d{1,3}(\.\d{1,3}){3}", 0.25, "raw_ip_link"),
    (r"\b(urgent|immediately|within 24 hours|final notice)\b", 0.15, "urgency_pressure"),
    (r"\bverify your account\b|\bconfirm your (identity|password)\b", 0.30, "credential_phishing"),
]

CODE_PATTERNS = [
    r"\b(?:code|otp|pin)\D{0,12}(\d{4,8})\b",
    r"\b(\d{6})\b",
    r"\b([A-Z0-9]{3}-[A-Z0-9]{3})\b",
]

INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060]")
LINK = re.compile(r"https?://[^\s\"'<>)]+", re.I)


def score(subject: str = "", text: str = "", html: str = "") -> dict:
    body = f"{subject}\n{text}\n{html}"
    hits, total = [], 0.0
    for pattern, weight, label in SIGNALS:
        if re.search(pattern, body, re.I):
            total += weight
            hits.append(label)
    if INVISIBLE.search(body):
        total += 0.25
        hits.append("invisible_characters")
    links = LINK.findall(body)
    if len(links) > 12:
        total += 0.15
        hits.append("link_flood")
    total = min(1.0, round(total, 2))
    return {
        "score": total,
        "signals": sorted(set(hits)),
        "verdict": "hostile" if total >= 0.6 else "suspicious" if total >= 0.3 else "clean",
        "links": links[:20],
    }


def extract(subject: str = "", text: str = "", html: str = "") -> dict:
    body = f"{subject}\n{text}\n{re.sub(r'<[^>]+>', ' ', html or '')}"
    codes: list[str] = []
    for pattern in CODE_PATTERNS:
        for m in re.finditer(pattern, body, re.I):
            if m.group(1) not in codes:
                codes.append(m.group(1))
    magic = sorted({u for u in LINK.findall(body)
                    if re.search(r"verify|confirm|activate|magic|token|login|signin|reset", u, re.I)})
    return {"codes": codes[:5], "magic_links": magic[:5]}
