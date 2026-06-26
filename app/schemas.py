"""Pydantic models for the /sort-ticket request and response.

Field names, enum string values, and optionality follow sections 2 – 4 of the
QueueStorm Warmup task specification exactly.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


# ── Enums (Section 4) ────────────────────────────────────────────────────

class CaseType(str, Enum):
    """Section 4.1 – case_type values."""
    wrong_transfer = "wrong_transfer"
    payment_failed = "payment_failed"
    refund_request = "refund_request"
    phishing_or_social_engineering = "phishing_or_social_engineering"
    other = "other"


class Severity(str, Enum):
    """Section 3 – severity values."""
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Department(str, Enum):
    """Section 4.2 – department values."""
    customer_support = "customer_support"
    dispute_resolution = "dispute_resolution"
    payments_ops = "payments_ops"
    fraud_risk = "fraud_risk"


# ── Request Model (Section 2) ────────────────────────────────────────────

class TicketRequest(BaseModel):
    """POST /sort-ticket request body.

    * ticket_id and message are required strings.
    * channel and locale are Optional[str] – accept any string or null,
      no strict enum validation; default to None if missing.
    """
    ticket_id: str
    channel: Optional[str] = None
    locale: Optional[str] = None
    message: str


# ── Response Model (Section 3) ───────────────────────────────────────────

class TicketResponse(BaseModel):
    """POST /sort-ticket response body."""
    ticket_id: str
    case_type: CaseType
    severity: Severity
    department: Department
    agent_summary: str
    human_review_required: bool
    confidence: float = Field(..., ge=0.0, le=1.0)
