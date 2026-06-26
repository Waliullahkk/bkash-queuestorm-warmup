"""Application configuration loaded from environment variables."""

import os
from dotenv import load_dotenv

load_dotenv()

# ── LLM / API settings (if you wire up an external model later) ──────────
LLM_API_KEY: str = os.getenv("LLM_API_KEY", "")
LLM_MODEL: str = os.getenv("LLM_MODEL", "")
LLM_BASE_URL: str = os.getenv("LLM_BASE_URL", "")

# ── Server settings ──────────────────────────────────────────────────────
HOST: str = os.getenv("HOST", "0.0.0.0")
PORT: int = int(os.getenv("PORT", "8000"))
