"""QueueStorm Warmup – FastAPI entry point.

Endpoints
---------
GET  /health       → service health check  (< 10 s, no deps)
POST /sort-ticket  → classify a single CRM ticket (< 30 s, no network)

Design notes
------------
* Fully **stateless** — no DB, no global mutable state.
* Custom exception handlers return clean JSON for 422 (validation) and 400
  (malformed body) instead of unhandled stack traces.
* Structured logging emits ticket_id, case_type, severity, and latency_ms
  for every /sort-ticket call.  No PII beyond the ticket metadata.
"""

from __future__ import annotations

import logging
import time

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.classifier import classify
from app.schemas import TicketRequest, TicketResponse

# ── Structured logger ────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger("queuestorm")

# ── App ──────────────────────────────────────────────────────────────────

app = FastAPI(
    title="QueueStorm Ticket Classifier",
    description="Classifies customer-support tickets by case type, severity, "
                "and department for the SUST CSE Carnival 2026 Hackathon.",
    version="1.0.0",
)


# ═══════════════════════════════════════════════════════════════════════════
# Exception handlers — clean JSON, never an unhandled stack trace
# ═══════════════════════════════════════════════════════════════════════════

@app.exception_handler(RequestValidationError)
async def validation_error_handler(
    _request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Return a tidy 422 when Pydantic validation fails."""
    errors = []
    for err in exc.errors():
        errors.append({
            "field": " → ".join(str(loc) for loc in err.get("loc", [])),
            "message": err.get("msg", "Validation error"),
            "type": err.get("type", "value_error"),
        })
    return JSONResponse(
        status_code=422,
        content={"detail": "Validation error", "errors": errors},
    )


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(
    _request: Request,
    exc: StarletteHTTPException,
) -> JSONResponse:
    """Catch Starlette-level HTTP errors (e.g. 400 for malformed JSON)."""
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(
    _request: Request,
    exc: Exception,
) -> JSONResponse:
    """Last-resort handler so the client always gets JSON, never a traceback."""
    logger.exception("Unhandled exception: %s", exc)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"},
    )


# ═══════════════════════════════════════════════════════════════════════════
# Endpoints
# ═══════════════════════════════════════════════════════════════════════════

@app.get("/health")
async def health():
    """Return a simple service health response.

    No dependencies checked — guaranteed well under 10 seconds.
    """
    return {"status": "ok"}


@app.post("/sort-ticket", response_model=TicketResponse)
async def sort_ticket(ticket: TicketRequest):
    """Accept one CRM ticket and return a structured classification.

    * Validates request via the Pydantic ``TicketRequest`` model.
    * Calls the deterministic ``classify()`` function (no network/LLM).
    * Echoes ``ticket_id`` from the request.
    * Logs ticket_id, case_type, severity, and latency_ms — no extra PII.
    """
    start = time.perf_counter()

    result = classify(ticket.message)

    response = TicketResponse(
        ticket_id=ticket.ticket_id,
        **result,
    )

    elapsed_ms = (time.perf_counter() - start) * 1000
    logger.info(
        "ticket_id=%s case_type=%s severity=%s latency_ms=%.2f",
        response.ticket_id,
        response.case_type.value,
        response.severity.value,
        elapsed_ms,
    )

    return response
