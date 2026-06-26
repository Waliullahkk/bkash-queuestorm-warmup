# QueueStorm Ticket Classifier

A lightweight, stateless, and fully deterministic FastAPI micro-service designed for the **SUST CSE Carnival 2026 Codex Community Hackathon – Mock Preliminary Round**.

It classifies customer-support tickets by **case type**, **severity**, and **department** using a highly optimized, rule-based keyword matching engine supporting both English and Bangla/Banglish.

---

## 1. Project Overview

The service analyzes free-text customer complaints and instantly maps them to structured JSON responses, answering four questions:
1. What kind of problem is this? (e.g., `wrong_transfer`, `phishing_or_social_engineering`)
2. How serious is it? (`low`, `medium`, `high`, `critical`)
3. Which team should handle it? (`customer_support`, `dispute_resolution`, `payments_ops`, `fraud_risk`)
4. What is a short, one-sentence agent summary?

The service is **fully rule-based**, meaning it requires **no LLM, no GPU, and no external API calls**. It guarantees millisecond response times and perfect determinism.

---

## 2. Installation & Running Locally

### Prerequisites
* Python 3.12+

### Install Steps
```bash
# 1. Clone the repository
git clone <repo-url>
cd <repo-name>

# 2. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate      # Linux/macOS
# .venv\Scripts\activate       # Windows

# 3. Install dependencies
pip install -r requirements.txt
```

### Environment Variables
**None are required.** Because this service uses a pure rule-based classifier rather than an external LLM, you do not need to configure any API keys or secrets. The `.env.example` file is included simply for completeness. 

The service will automatically bind to the `$PORT` environment variable (falling back to `8000`) for seamless cloud deployment.

### Run Command
```bash
uvicorn app.main:app --reload
```

### Docker Run Command
```bash
docker build -t queuestorm .
docker run -p 8000:8000 -e PORT=8000 queuestorm
```

---

## 3. API Endpoints

### `GET /health`
Returns a simple 200 OK to verify the service is running. Guaranteed to respond well under 10 seconds.
```json
{
  "status": "ok"
}
```

### `POST /sort-ticket`
Accepts a JSON body containing a CRM ticket and returns a structured classification. Response times are well under 30 seconds (typically < 5ms).

#### Example Requests & Responses (The 5 Public Sample Cases)

**Sample 1: Wrong Transfer (High)**
* **Request:** `{"ticket_id": "T-001", "message": "I sent 3000 to wrong number"}`
* **Response:**
```json
{
  "ticket_id": "T-001",
  "case_type": "wrong_transfer",
  "severity": "high",
  "department": "dispute_resolution",
  "agent_summary": "Customer reports sending money to the wrong recipient and is requesting recovery assistance.",
  "human_review_required": false,
  "confidence": 0.9
}
```

**Sample 2: Payment Failed (High)**
* **Request:** `{"ticket_id": "T-002", "message": "Payment failed but balance deducted"}`
* **Response:**
```json
{
  "ticket_id": "T-002",
  "case_type": "payment_failed",
  "severity": "high",
  "department": "payments_ops",
  "agent_summary": "Customer reports a failed payment or transaction issue where the balance may have been deducted.",
  "human_review_required": false,
  "confidence": 0.9
}
```

**Sample 3: Phishing / Social Engineering (Critical)**
* **Request:** `{"ticket_id": "T-003", "message": "Someone called asking my OTP, is that bKash?"}`
* **Response:**
```json
{
  "ticket_id": "T-003",
  "case_type": "phishing_or_social_engineering",
  "severity": "critical",
  "department": "fraud_risk",
  "agent_summary": "Customer reports a potential phishing or social-engineering attempt. Immediate review by the fraud-risk team is recommended.",
  "human_review_required": true,
  "confidence": 0.95
}
```

**Sample 4: Refund Request (Low)**
* **Request:** `{"ticket_id": "T-004", "message": "Please refund my last transaction, I changed my mind"}`
* **Response:**
```json
{
  "ticket_id": "T-004",
  "case_type": "refund_request",
  "severity": "low",
  "department": "customer_support",
  "agent_summary": "Customer is requesting a refund for a recent transaction.",
  "human_review_required": false,
  "confidence": 0.85
}
```

**Sample 5: Other (Low)**
* **Request:** `{"ticket_id": "T-005", "message": "App crashed when I opened it"}`
* **Response:**
```json
{
  "ticket_id": "T-005",
  "case_type": "other",
  "severity": "low",
  "department": "customer_support",
  "agent_summary": "Customer has reported a general issue that does not fall into a standard category. Manual triage may be needed.",
  "human_review_required": false,
  "confidence": 0.5
}
```

---

## 4. Safety Rule Enforcement

**The Rule (Section 5):** The `agent_summary` field must *never* ask the customer to share their PIN, OTP, password, or full card number.

**How it's enforced:**
1. **Fixed Templates:** We strictly prevent echoing user input back into the `agent_summary`. Summaries are generated using fixed, neutral templates based solely on the matched `case_type`.
2. **Regex Guard:** All summaries are passed through a `sanitize_summary()` function. It uses a regex sweep to search for adversarial tokens (`pin`, `otp`, `password`, or any 16-digit number sequence) and aggressively censors them with `***`.
3. **Test Battery:** Our Pytest suite includes an adversarial safety battery testing nested edge-cases, floods, and Banglish injection attempts to ensure the safety rule cannot be bypassed.

---

## 5. Known Limitations

* **Rule-based, not ML:** The service relies entirely on a deterministic keyword-matching priority chain. It does not possess semantic or contextual understanding. If a user misspells keywords in ways not explicitly covered, it may default to the `other` category.
* **Bilingual Keyword Set:** While the classifier handles both English and Bangla/Banglish terms natively, the existing keyword lists inside `app/classifier.py` represent a starting baseline. They must be expanded iteratively to capture all real-world customer vernacular. 

---

## 6. Deployment Replication Runbook

This guide satisfies the "deployment replication documentation" requirement for the submission, enabling judges to quickly replicate a live deploy via PaaS tools like Render or Railway.

### Deploying via Render (Recommended)
This repository includes a `render.yaml` configuration for immediate setup.

1. Create a free account on [Render](https://render.com/).
2. From the Render Dashboard, click **New +** and select **Blueprint**.
3. Connect your GitHub account and select this repository.
4. Render will detect the `render.yaml` file, automatically setting up the `web` service environment (Python 3.12, `pip install`, and the `uvicorn` start command).
5. Click **Apply**.
6. Wait 2-3 minutes for the build to complete. The Live API URL will be displayed in the dashboard.

### Deploying via Railway
1. Create an account on [Railway](https://railway.app/).
2. Click **New Project** → **Deploy from GitHub repo**.
3. Select this repository.
4. Railway will automatically detect the `Dockerfile`.
5. Once the build finishes, go to the **Settings** tab of the service, navigate to **Networking**, and click **Generate Domain** to expose your API publicly.
6. Railway automatically passes the `$PORT` environment variable natively, which the Dockerfile successfully parses. No custom variables are needed.
