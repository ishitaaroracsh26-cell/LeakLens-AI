"""
Simple configuration file for LeakLens-AI.
Reads settings from the .env file using standard Python os.getenv().
"""

import os
from dotenv import load_dotenv

# Load variables from .env file (if it exists)
load_dotenv()


class Settings:
    """Holds all app settings with safe default values."""

    def __init__(self):
        # Basic app info
        self.app_name = os.getenv("APP_NAME", "LeakLens-AI")
        self.app_env = os.getenv("APP_ENV", "development")
        self.debug = os.getenv("DEBUG", "false").lower() == "true"

        # Frontend URLs allowed to call this backend (CORS)
        self.allowed_origins = os.getenv(
            "ALLOWED_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000",
        )

        # SQLite database file path
        self.database_url = os.getenv("DATABASE_URL", "sqlite:///./leaklens.db")

        # File upload & security limits
        self.max_upload_size_mb = int(os.getenv("MAX_UPLOAD_SIZE_MB", "10"))
        self.rate_limit_requests = int(os.getenv("RATE_LIMIT_REQUESTS", "60"))
        self.rate_limit_window_seconds = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
        self.store_raw_content = os.getenv("STORE_RAW_CONTENT", "false").lower() == "true"

        # NLP model settings
        self.spacy_model = os.getenv("SPACY_MODEL", "en_core_web_lg")
        self.default_score_threshold = float(os.getenv("DEFAULT_SCORE_THRESHOLD", "0.4"))

        # Optional external API keys (never hardcode keys here!)
        self.huggingface_api_key = os.getenv("HUGGINGFACE_API_KEY", "")
        self.huggingface_model = os.getenv("HUGGINGFACE_MODEL", "facebook/bart-large-mnli")
        self.virustotal_api_key = os.getenv("VIRUSTOTAL_API_KEY", "")
        self.google_safe_browsing_api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")

    @property
    def cors_origins(self):
        # Split comma-separated URLs into a clean Python list
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]

    @property
    def max_upload_bytes(self):
        # Convert MB to bytes (1 MB = 1024 * 1024 bytes)
        return self.max_upload_size_mb * 1024 * 1024


def get_settings():
    """Return a Settings object reading current environment variables."""
    return Settings()


# Kept for test compatibility when tests override env vars
get_settings.cache_clear = lambda: None
