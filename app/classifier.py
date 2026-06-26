"""Rule-based ticket classifier.

Priority order (first match wins):
  1. phishing_or_social_engineering   → severity: critical,  dept: fraud_risk
  2. wrong_transfer                   → severity: high,      dept: dispute_resolution
  3. payment_failed                   → severity: high,      dept: payments_ops
  4. refund_request
       a. contested / urgent refund   → severity: medium,    dept: dispute_resolution
       b. simple / routine refund     → severity: low,       dept: customer_support
  5. other                            → severity: low,       dept: customer_support

All keyword matching is **case-insensitive** and **substring-based**.
"""

from __future__ import annotations

import re

# ────────────────────────────────────────────────────────────────────────────
# Keyword lists (English + Bangla / Banglish)
# Each list is easy to extend — just append new strings.
# ────────────────────────────────────────────────────────────────────────────

_PHISHING_KEYWORDS: list[str] = [
    # English
    "otp", "pin", "password", "phishing", "scam", "fraud",
    "social engineering", "suspicious call", "suspicious sms",
    "asking for my", "asking my", "share your", "give your",
    "tell your", "asking for pin", "asking for otp",
    "pretending to be", "impersonat", "fake call", "fake sms",
    "hack", "identity theft",
    "someone called", "someone messaged", "someone texted",
    # Bangla / Banglish
    "প্রতারণা", "জালিয়াতি", "ফিশিং", "পিন", "ওটিপি", "পাসওয়ার্ড",
    "সন্দেহজনক", "ভুয়া কল", "ভুয়া এসএমএস",
    "protharon", "jaliati", "vuya call", "vuya sms",
    "pin dite bolche", "otp dite bolche", "pin chase",
    "otp chase", "password chase", "pin dhorte", "scammer",
]

_WRONG_TRANSFER_KEYWORDS: list[str] = [
    # English
    "wrong number", "wrong person", "wrong recipient", "wrong account",
    "wrong transfer", "sent to wrong", "transferred to wrong",
    "sent money to the wrong", "mistakenly sent", "accidentally sent",
    "accidental transfer", "sent by mistake", "wrong bkash",
    "wrong mobile", "incorrect number", "incorrect recipient",
    # Bangla / Banglish
    "ভুল নম্বর", "ভুল ট্রান্সফার", "ভুলে পাঠিয়েছি", "ভুল একাউন্ট",
    "ভুল ব্যক্তি",
    "bhul number", "bhul account", "bhul transfer",
    "vul number", "vul account", "vul e pathaise",
    "vul numbore", "bhul kore pathaise", "wrong e pathaise",
    "vul manush", "wrong numbore send",
]

_PAYMENT_FAILED_KEYWORDS: list[str] = [
    # English
    "payment failed", "transaction failed", "failed transaction",
    "balance deducted", "deducted but", "money deducted",
    "did not go through", "didn't go through", "not received",
    "failed but", "stuck transaction", "pending transaction",
    "payment not completed", "transaction not completed",
    "timed out", "timeout", "server error",
    "double charged", "charged twice",
    # Bangla / Banglish
    "পেমেন্ট ব্যর্থ", "ট্রানজেকশন ব্যর্থ", "ব্যালেন্স কেটে নিয়েছে",
    "টাকা কেটেছে", "টাকা চলে গেছে",
    "payment hoy nai", "taka kete nise", "taka cole gese",
    "balance kete gese", "transaction fail", "payment complete hoy nai",
    "taka gese kintu", "balance kome gese", "fail hoise",
    "kaj koreni", "kaj hoy nai",
]

_REFUND_KEYWORDS: list[str] = [
    # English
    "refund", "money back", "get my money back", "return my money",
    "changed my mind", "cancel", "reimburse", "reverse",
    "want my money", "give back",
    # Bangla / Banglish
    "রিফান্ড", "টাকা ফেরত", "ফেরত দিন", "ফেরত চাই",
    "refund chai", "taka ferot", "ferot den", "ferot chai",
    "refund dite hobe", "refund korte hobe", "taka fera",
    "cancel koren", "cancel korte chai",
]

_CONTESTED_REFUND_KEYWORDS: list[str] = [
    # English — signals that the refund is disputed / urgent / contested
    "unauthorized", "did not authorize", "didn't authorize",
    "not authorized", "dispute", "contested", "fraudulent charge",
    "never received", "not delivered", "wrong item",
    "wrong product", "defective", "damaged",
    "overcharged", "double charged", "charged twice",
    "merchant refused", "seller refused", "won't refund",
    "refuse to refund", "denied my refund", "urgent refund",
    "immediately", "emergency",
    # Bangla / Banglish
    "অনুমোদন ছাড়া", "অননুমোদিত", "বিতর্কিত", "জরুরি রিফান্ড",
    "onumodon chara", "dispute korte chai", "contested refund",
    "jomuri refund", "refund dey nai", "refund dicche na",
]


# ────────────────────────────────────────────────────────────────────────────
# Fixed-template agent summaries (one per case_type)
# ────────────────────────────────────────────────────────────────────────────

_SUMMARY_TEMPLATES: dict[str, str] = {
    "phishing_or_social_engineering": (
        "Customer reports a potential phishing or social-engineering attempt. "
        "Immediate review by the fraud-risk team is recommended."
    ),
    "wrong_transfer": (
        "Customer reports sending money to the wrong recipient and is "
        "requesting recovery assistance."
    ),
    "payment_failed": (
        "Customer reports a failed payment or transaction issue where the "
        "balance may have been deducted."
    ),
    "refund_request": (
        "Customer is requesting a refund for a recent transaction."
    ),
    "other": (
        "Customer has reported a general issue that does not fall into a "
        "standard category. Manual triage may be needed."
    ),
}


# ────────────────────────────────────────────────────────────────────────────
# Safety guard — unit-testable standalone function
# ────────────────────────────────────────────────────────────────────────────

_UNSAFE_PATTERN = re.compile(
    r"\b(pin|otp|password|card\s*number)\b",
    re.IGNORECASE,
)


def sanitize_summary(summary: str) -> str:
    """Remove any occurrence of PIN / OTP / password / card number from *summary*.

    This is a **hard safety rule** (spec section 5): the agent_summary field
    must never ask the customer to share sensitive credentials.  The function
    replaces every match with ``***``.

    >>> sanitize_summary("Please share your PIN and OTP")
    'Please share your *** and ***'
    """
    return _UNSAFE_PATTERN.sub("***", summary)


# ────────────────────────────────────────────────────────────────────────────
# Internal helpers
# ────────────────────────────────────────────────────────────────────────────

def _matches(text: str, keywords: list[str]) -> bool:
    """Return ``True`` if any keyword appears as a substring in *text*.

    Both *text* and every keyword are compared lower-cased.
    """
    return any(kw in text for kw in keywords)


# Pre-lower all keyword lists once at import time for speed.
_PHISHING_KEYWORDS[:] = [k.lower() for k in _PHISHING_KEYWORDS]
_WRONG_TRANSFER_KEYWORDS[:] = [k.lower() for k in _WRONG_TRANSFER_KEYWORDS]
_PAYMENT_FAILED_KEYWORDS[:] = [k.lower() for k in _PAYMENT_FAILED_KEYWORDS]
_REFUND_KEYWORDS[:] = [k.lower() for k in _REFUND_KEYWORDS]
_CONTESTED_REFUND_KEYWORDS[:] = [k.lower() for k in _CONTESTED_REFUND_KEYWORDS]


# ────────────────────────────────────────────────────────────────────────────
# Public API
# ────────────────────────────────────────────────────────────────────────────

def classify(message: str) -> dict:
    """Classify a customer message and return all response fields except
    ``ticket_id``.

    Returns
    -------
    dict with keys:
        case_type              : str
        severity               : str
        department             : str
        agent_summary          : str
        human_review_required  : bool
        confidence             : float
    """

    # ── Edge case: empty / whitespace-only message ───────────────────
    if not message or not message.strip():
        return {
            "case_type": "other",
            "severity": "low",
            "department": "customer_support",
            "agent_summary": (
                "Message content was empty or unclear; manual review recommended."
            ),
            "human_review_required": False,
            "confidence": 0.3,
        }

    text = message.lower()

    # ── Priority 1: Phishing / social engineering ────────────────────
    if _matches(text, _PHISHING_KEYWORDS):
        case_type = "phishing_or_social_engineering"
        severity = "critical"
        department = "fraud_risk"
        human_review = True
        confidence = 0.95

    # ── Priority 2: Wrong transfer ───────────────────────────────────
    elif _matches(text, _WRONG_TRANSFER_KEYWORDS):
        case_type = "wrong_transfer"
        severity = "high"
        department = "dispute_resolution"
        human_review = False
        confidence = 0.90

    # ── Priority 3: Payment failed ───────────────────────────────────
    elif _matches(text, _PAYMENT_FAILED_KEYWORDS):
        case_type = "payment_failed"
        severity = "high"
        department = "payments_ops"
        human_review = False
        confidence = 0.90

    # ── Priority 4: Refund request ───────────────────────────────────
    #    Section 4.2 split: contested → medium / dispute_resolution
    #                       simple    → low    / customer_support
    elif _matches(text, _REFUND_KEYWORDS):
        case_type = "refund_request"
        if _matches(text, _CONTESTED_REFUND_KEYWORDS):
            severity = "medium"
            department = "dispute_resolution"
            confidence = 0.85
        else:
            severity = "low"
            department = "customer_support"
            confidence = 0.85
        human_review = False

    # ── Priority 5: Other (fallback) ─────────────────────────────────
    else:
        case_type = "other"
        severity = "low"
        department = "customer_support"
        human_review = False
        confidence = 0.50

    # ── Build summary from fixed template & sanitize ─────────────────
    agent_summary = sanitize_summary(_SUMMARY_TEMPLATES[case_type])

    return {
        "case_type": case_type,
        "severity": severity,
        "department": department,
        "agent_summary": agent_summary,
        "human_review_required": human_review,
        "confidence": confidence,
    }
