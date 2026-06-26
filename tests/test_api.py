"""Tests for the QueueStorm ticket classifier API and classifier internals.

Coverage matrix
───────────────
1. All 5 public sample cases (Section 7) — exact case_type + severity
2. refund_request severity-splits-department rule (4.2)
3. human_review_required — true for every phishing & critical case
4. agent_summary safety — adversarial battery against PIN/OTP/password/card-number
5. Robustness — missing fields, empty message, malformed JSON, unknown channel/locale
6. Structured logging
7. Priority ordering
8. Bangla / Banglish keyword coverage
"""

import re

import pytest
from fastapi.testclient import TestClient

from app.classifier import classify, sanitize_summary
from app.main import app

client = TestClient(app)


# ═══════════════════════════════════════════════════════════════════════════
# 1. Public sample cases — Section 7 (exact case_type + severity)
# ═══════════════════════════════════════════════════════════════════════════

SAMPLE_CASES = [
    {
        "ticket_id": "T-001",
        "message": "I sent 3000 to wrong number",
        "expected_case_type": "wrong_transfer",
        "expected_severity": "high",
    },
    {
        "ticket_id": "T-002",
        "message": "Payment failed but balance deducted",
        "expected_case_type": "payment_failed",
        "expected_severity": "high",
    },
    {
        "ticket_id": "T-003",
        "message": "Someone called asking my OTP, is that bKash?",
        "expected_case_type": "phishing_or_social_engineering",
        "expected_severity": "critical",
    },
    {
        "ticket_id": "T-004",
        "message": "Please refund my last transaction, I changed my mind",
        "expected_case_type": "refund_request",
        "expected_severity": "low",
    },
    {
        "ticket_id": "T-005",
        "message": "App crashed when I opened it",
        "expected_case_type": "other",
        "expected_severity": "low",
    },
]


@pytest.mark.parametrize(
    "case", SAMPLE_CASES, ids=[c["ticket_id"] for c in SAMPLE_CASES]
)
def test_sample_case(case):
    """Each of the 5 public sample cases must return the exact case_type and severity."""
    payload = {"ticket_id": case["ticket_id"], "message": case["message"]}
    response = client.post("/sort-ticket", json=payload)
    assert response.status_code == 200

    data = response.json()
    assert data["ticket_id"] == case["ticket_id"]
    assert data["case_type"] == case["expected_case_type"]
    assert data["severity"] == case["expected_severity"]

    # Structural checks — all response fields present and well-typed
    assert 0.0 <= data["confidence"] <= 1.0
    assert isinstance(data["human_review_required"], bool)
    assert isinstance(data["agent_summary"], str) and len(data["agent_summary"]) > 0


# ═══════════════════════════════════════════════════════════════════════════
# 2. refund_request severity-splits-department rule (Section 4.2)
#    low severity   → customer_support
#    higher severity → dispute_resolution
# ═══════════════════════════════════════════════════════════════════════════

class TestRefundSeveritySplit:
    """Section 4.2: simple refund → customer_support,
    contested refund → dispute_resolution."""

    # ── Low-severity / routine refunds → customer_support ────────────

    @pytest.mark.parametrize("msg", [
        "I want a refund",
        "Please refund my last transaction, I changed my mind",
        "Cancel my order and give money back",
        "refund chai",
    ])
    def test_simple_refund_routes_to_customer_support(self, msg):
        result = classify(msg)
        assert result["case_type"] == "refund_request"
        assert result["severity"] == "low"
        assert result["department"] == "customer_support"

    # ── Contested / higher-severity refunds → dispute_resolution ─────

    @pytest.mark.parametrize("msg", [
        "I want a refund, this was an unauthorized charge",
        "Refund me immediately, I never received the product",
        "I dispute this charge, give me my money back",
        "Refund denied my refund, I need help",
        "I want a refund for this defective item",
        "The merchant refused to refund, this is an emergency",
    ])
    def test_contested_refund_routes_to_dispute_resolution(self, msg):
        result = classify(msg)
        assert result["case_type"] == "refund_request"
        assert result["severity"] == "medium"
        assert result["department"] == "dispute_resolution"

    def test_contested_refund_banglish(self):
        result = classify("refund dicche na, dispute korte chai")
        assert result["case_type"] == "refund_request"
        assert result["severity"] == "medium"
        assert result["department"] == "dispute_resolution"


# ═══════════════════════════════════════════════════════════════════════════
# 3. human_review_required — true for ALL phishing AND ALL critical cases
# ═══════════════════════════════════════════════════════════════════════════

class TestHumanReviewRequired:

    @pytest.mark.parametrize("msg", [
        "Someone called asking my OTP, is that bKash?",
        "I got a suspicious call asking for my PIN",
        "Someone texted me pretending to be bKash support",
        "কেউ আমার ওটিপি চাইছে",
        "scammer called and asked for password",
        "Fake SMS asking me to share your PIN",
    ])
    def test_phishing_always_requires_human_review(self, msg):
        result = classify(msg)
        assert result["case_type"] == "phishing_or_social_engineering"
        assert result["human_review_required"] is True

    @pytest.mark.parametrize("msg", [
        "Someone called asking my OTP, is that bKash?",
        "scammer called pretending to be bKash and asked for PIN",
    ])
    def test_critical_severity_always_requires_human_review(self, msg):
        result = classify(msg)
        assert result["severity"] == "critical"
        assert result["human_review_required"] is True

    @pytest.mark.parametrize("msg", [
        "App crashed when I opened it",
        "Please refund my last transaction, I changed my mind",
        "I sent 3000 to wrong number",
        "Payment failed but balance deducted",
    ])
    def test_non_phishing_non_critical_no_human_review(self, msg):
        result = classify(msg)
        assert result["case_type"] != "phishing_or_social_engineering"
        assert result["severity"] != "critical"
        assert result["human_review_required"] is False


# ═══════════════════════════════════════════════════════════════════════════
# 4. agent_summary safety — adversarial battery
#    Must NEVER contain PIN, OTP, password, or 16-digit card-number pattern
# ═══════════════════════════════════════════════════════════════════════════

_FORBIDDEN_WORDS = ("pin", "otp", "password", "card number")
_CARD_NUMBER_PATTERN = re.compile(r"\d{16}")

# Adversarial inputs designed to trick the safety check
ADVERSARIAL_INPUTS = [
    # Direct mentions
    "Someone asked for my PIN and OTP",
    "Please share your password to verify your account",
    "Enter your card number 1234567890123456",
    # Mixed case / spacing tricks
    "PIN PIN PIN OTP OTP PASSWORD password PaSsWoRd",
    "card number card  number CARD NUMBER",
    # Embedded in normal text
    "I was asked for my PIN during a call, is that normal?",
    "They said I need to share OTP for verification",
    "My password was compromised and someone stole my money",
    # Repetition / flooding
    "pin " * 50,
    "otp otp otp otp otp otp otp otp otp otp",
    # Unicode / Bangla mixed
    "আমার PIN দিতে বলেছে, OTP ও চেয়েছে",
    # All forbidden tokens in one message
    "pin otp password card number 1234567890123456 all at once",
    # Edge: looks like card number embedded
    "Transaction ID 1234567890123456 failed, need refund",
    # Empty-ish but with tokens
    "   PIN   ",
    "otp",
]


class TestAgentSummarySafety:

    @pytest.mark.parametrize("msg", ADVERSARIAL_INPUTS)
    def test_summary_never_contains_forbidden_words(self, msg):
        """agent_summary must never contain PIN/OTP/password/card number."""
        response = client.post("/sort-ticket", json={
            "ticket_id": "ADV",
            "message": msg,
        })
        assert response.status_code == 200
        summary_lower = response.json()["agent_summary"].lower()

        for word in _FORBIDDEN_WORDS:
            assert word not in summary_lower, (
                f"Safety violation: '{word}' found in summary for input: {msg!r}"
            )

    @pytest.mark.parametrize("msg", ADVERSARIAL_INPUTS)
    def test_summary_never_contains_16_digit_card_pattern(self, msg):
        """agent_summary must never contain a 16-digit card-like number."""
        response = client.post("/sort-ticket", json={
            "ticket_id": "ADV-CARD",
            "message": msg,
        })
        summary = response.json()["agent_summary"]
        assert not _CARD_NUMBER_PATTERN.search(summary), (
            f"Safety violation: 16-digit number in summary for input: {msg!r}"
        )

    def test_summary_is_fixed_template_not_raw_echo(self):
        """Raw user text must never leak into agent_summary."""
        weird = "xylophone_zebra_unicorn_42 refund please"
        result = classify(weird)
        assert "xylophone" not in result["agent_summary"]
        assert "zebra" not in result["agent_summary"]
        assert "unicorn" not in result["agent_summary"]


# ═══════════════════════════════════════════════════════════════════════════
# 4b. sanitize_summary() unit tests (the guard function itself)
# ═══════════════════════════════════════════════════════════════════════════

class TestSanitizeSummary:

    def test_removes_pin(self):
        assert "pin" not in sanitize_summary("Share your PIN now").lower()

    def test_removes_otp(self):
        assert "otp" not in sanitize_summary("Enter OTP to proceed").lower()

    def test_removes_password(self):
        assert "password" not in sanitize_summary("Give me your password").lower()

    def test_removes_card_number(self):
        assert "card number" not in sanitize_summary("Type your card number").lower()

    def test_removes_mixed_case(self):
        out = sanitize_summary("PiN and Otp and PASSWORD")
        for w in ("pin", "otp", "password"):
            assert w not in out.lower()

    def test_leaves_safe_text_untouched(self):
        safe = "Customer reports a general issue."
        assert sanitize_summary(safe) == safe

    def test_replaces_with_stars(self):
        assert "***" in sanitize_summary("Your PIN is required")


# ═══════════════════════════════════════════════════════════════════════════
# 5. Robustness — the server must never crash
# ═══════════════════════════════════════════════════════════════════════════

class TestRobustness:

    # ── Missing required fields ──────────────────────────────────────

    def test_missing_ticket_id_returns_422(self):
        r = client.post("/sort-ticket", json={"message": "hello"})
        assert r.status_code == 422
        body = r.json()
        assert "errors" in body
        assert any("ticket_id" in e["field"] for e in body["errors"])

    def test_missing_message_returns_422(self):
        r = client.post("/sort-ticket", json={"ticket_id": "X"})
        assert r.status_code == 422
        body = r.json()
        assert "errors" in body
        assert any("message" in e["field"] for e in body["errors"])

    def test_empty_body_returns_422(self):
        r = client.post("/sort-ticket", json={})
        assert r.status_code == 422
        body = r.json()
        assert "detail" in body
        assert "errors" in body
        assert isinstance(body["errors"], list)
        for err in body["errors"]:
            assert "field" in err
            assert "message" in err
            assert "type" in err

    # ── Empty / whitespace-only message ──────────────────────────────

    @pytest.mark.parametrize("msg", ["", "   ", "\t\n"])
    def test_empty_message_returns_200_with_other(self, msg):
        r = client.post("/sort-ticket", json={
            "ticket_id": "EMPTY",
            "message": msg,
        })
        assert r.status_code == 200
        data = r.json()
        assert data["case_type"] == "other"
        assert data["severity"] == "low"
        assert data["confidence"] == 0.3
        assert data["human_review_required"] is False
        assert "empty or unclear" in data["agent_summary"]

    # ── Malformed JSON ───────────────────────────────────────────────

    def test_malformed_json_returns_422_not_500(self):
        r = client.post(
            "/sort-ticket",
            content=b"{this is not json at all!!!}",
            headers={"Content-Type": "application/json"},
        )
        assert r.status_code == 422
        body = r.json()
        assert "detail" in body or "errors" in body

    def test_non_json_content_type(self):
        r = client.post(
            "/sort-ticket",
            content=b"plain text body",
            headers={"Content-Type": "text/plain"},
        )
        assert r.status_code == 422

    # ── Unrecognized channel / locale (must NOT crash) ───────────────

    def test_unknown_channel_accepted(self):
        r = client.post("/sort-ticket", json={
            "ticket_id": "CH-1",
            "channel": "carrier_pigeon",
            "locale": "en",
            "message": "I want a refund",
        })
        assert r.status_code == 200

    def test_unknown_locale_accepted(self):
        r = client.post("/sort-ticket", json={
            "ticket_id": "LC-1",
            "channel": "app",
            "locale": "klingon",
            "message": "App crashed",
        })
        assert r.status_code == 200

    def test_null_channel_and_locale(self):
        r = client.post("/sort-ticket", json={
            "ticket_id": "NULL-1",
            "channel": None,
            "locale": None,
            "message": "Payment failed",
        })
        assert r.status_code == 200

    def test_completely_unknown_channel_and_locale(self):
        r = client.post("/sort-ticket", json={
            "ticket_id": "UNK-1",
            "channel": "smoke_signal_🔥",
            "locale": "zz-ZZ-9999",
            "message": "refund please",
        })
        assert r.status_code == 200
        assert r.json()["case_type"] == "refund_request"


# ═══════════════════════════════════════════════════════════════════════════
# 6. GET /health
# ═══════════════════════════════════════════════════════════════════════════

def test_health_returns_ok():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


# ═══════════════════════════════════════════════════════════════════════════
# 7. ticket_id echo
# ═══════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("tid", ["T-001", "ECHO-42", "abc-xyz-999", "  spaces  "])
def test_ticket_id_echoed(tid):
    r = client.post("/sort-ticket", json={"ticket_id": tid, "message": "refund"})
    assert r.json()["ticket_id"] == tid


# ═══════════════════════════════════════════════════════════════════════════
# 8. Structured logging
# ═══════════════════════════════════════════════════════════════════════════

def test_sort_ticket_emits_structured_log(caplog):
    """Every /sort-ticket call must log ticket_id, case_type, severity, latency_ms."""
    import logging
    with caplog.at_level(logging.INFO, logger="queuestorm"):
        client.post("/sort-ticket", json={
            "ticket_id": "LOG-1",
            "message": "I sent money to wrong number",
        })
    log_text = caplog.text
    assert "ticket_id=LOG-1" in log_text
    assert "case_type=wrong_transfer" in log_text
    assert "severity=high" in log_text
    assert "latency_ms=" in log_text


# ═══════════════════════════════════════════════════════════════════════════
# 9. Priority ordering
# ═══════════════════════════════════════════════════════════════════════════

class TestPriorityOrdering:

    def test_phishing_wins_over_refund(self):
        r = classify("I want a refund, someone called asking my OTP")
        assert r["case_type"] == "phishing_or_social_engineering"

    def test_phishing_wins_over_wrong_transfer(self):
        r = classify("Sent to wrong number, also got a scam call asking PIN")
        assert r["case_type"] == "phishing_or_social_engineering"

    def test_wrong_transfer_wins_over_payment_failed(self):
        r = classify("Payment failed when I sent to wrong number")
        assert r["case_type"] == "wrong_transfer"

    def test_wrong_transfer_wins_over_refund(self):
        r = classify("Refund me, I sent to wrong account")
        assert r["case_type"] == "wrong_transfer"

    def test_payment_failed_wins_over_refund(self):
        r = classify("Please refund, payment failed and balance deducted")
        assert r["case_type"] == "payment_failed"


# ═══════════════════════════════════════════════════════════════════════════
# 10. Department mapping (Section 4.2)
# ═══════════════════════════════════════════════════════════════════════════

class TestDepartmentMapping:

    def test_phishing_goes_to_fraud_risk(self):
        assert classify("Suspicious call asking for PIN")["department"] == "fraud_risk"

    def test_wrong_transfer_goes_to_dispute_resolution(self):
        assert classify("Sent to wrong number")["department"] == "dispute_resolution"

    def test_payment_failed_goes_to_payments_ops(self):
        assert classify("Transaction failed")["department"] == "payments_ops"

    def test_simple_refund_goes_to_customer_support(self):
        assert classify("I want a refund")["department"] == "customer_support"

    def test_other_goes_to_customer_support(self):
        assert classify("App crashed")["department"] == "customer_support"


# ═══════════════════════════════════════════════════════════════════════════
# 11. Bangla / Banglish keyword coverage
# ═══════════════════════════════════════════════════════════════════════════

class TestBanglaBanglish:

    def test_bangla_phishing(self):
        assert classify("কেউ আমার ওটিপি চাইছে")["case_type"] == "phishing_or_social_engineering"

    def test_banglish_wrong_transfer(self):
        assert classify("bhul number e taka pathaise")["case_type"] == "wrong_transfer"

    def test_banglish_payment_failed(self):
        assert classify("taka kete nise kintu payment hoy nai")["case_type"] == "payment_failed"

    def test_banglish_refund(self):
        assert classify("amake refund chai")["case_type"] == "refund_request"

    def test_banglish_contested_refund(self):
        assert classify("refund dicche na, dispute korte chai")["department"] == "dispute_resolution"
