import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BASE_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=[str(PROJECT_ROOT / ".env"), str(BASE_DIR / ".env")],
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "AI Agent Hunter"
    APP_ENV: str = "development"
    APP_DEBUG: bool = False
    SECRET_KEY: str = ""
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 720
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    MONGODB_URI: str = "mongodb://127.0.0.1:27017"
    MONGODB_DB_NAME: str = "ai_agent_hunter"

    LLM_PROVIDER: str = "gemini"
    LLM_MODEL: str = "gemini-2.5-flash"
    GEMINI_API_KEY: str = ""
    OPENAI_API_KEY: str = ""
    ANTHROPIC_API_KEY: str = ""
    OLLAMA_BASE_URL: str = "http://127.0.0.1:11434"

    GITHUB_TOKEN: str = ""
    SHODAN_API_KEY: str = ""
    SERPER_API_KEY: str = ""

    SEMGREP_PATH: str = ""
    GITLEAKS_PATH: str = ""
    OSV_SCANNER_PATH: str = ""
    TRIVY_PATH: str = ""
    BANDIT_PATH: str = ""
    NPM_AUDIT_PATH: str = ""
    NUCLEI_PATH: str = ""

    ZAP_API_URL: str = ""
    ZAP_API_KEY: str = ""

    ACTIVE_SCAN_ENABLED: bool = True
    DOMAIN_ALLOWLIST: str = ""
    ALLOW_PRIVATE_NETWORK_TARGETS: bool = False
    MAX_UPLOAD_SIZE_MB: int = 50
    MAX_ZIP_FILES: int = 2000
    MAX_ZIP_UNCOMPRESSED_MB: int = 150
    SCAN_TIMEOUT_SECONDS: int = 180
    HTTP_TIMEOUT_SECONDS: int = 12
    MAX_REDIRECTS: int = 5
    RATE_LIMIT_PER_MINUTE: int = 60
    USER_AGENT: str = "AI-Agent-Hunter/1.0 (Defensive Security Platform)"

    # --- Single Admin Account (strictly ONE admin allowed) ---
    ADMIN_EMAIL: str = ""
    ADMIN_PASSWORD: str = ""
    ADMIN_FULL_NAME: str = "Platform Administrator"

    # --- SMTP Email Alerting (alerts sent ONLY to admin) ---
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM: str = ""
    SMTP_USE_TLS: bool = True
    ALERT_EMAIL_TO: str = ""
    RESEND_API_KEY: str = ""
    BREVO_API_KEY: str = ""

    # --- 24/7 Defensive AI Threat Watchdog ---
    WATCHDOG_ENABLED: bool = True
    WATCHDOG_INTERVAL_MINUTES: int = 30
    WATCHDOG_MIN_EMAIL_SEVERITY: str = "High"
    WATCHDOG_MONITOR_AGENTS: bool = True

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def domain_allowlist_set(self) -> set[str]:
        return {d.strip().lower().lstrip(".") for d in self.DOMAIN_ALLOWLIST.split(",") if d.strip()}

    @property
    def upload_dir(self) -> Path:
        p = BASE_DIR / "uploads"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def reports_dir(self) -> Path:
        p = BASE_DIR / "reports_cache"
        p.mkdir(parents=True, exist_ok=True)
        return p


_EPHEMERAL_SECRET: str = ""


@lru_cache()
def get_settings() -> Settings:
    global _EPHEMERAL_SECRET
    s = Settings()
    if not s.SECRET_KEY or s.SECRET_KEY.startswith("change-this"):
        # Persist a generated local secret file so tokens survive restarts without hardcoding
        secret_file = BASE_DIR / ".local_secret"
        if secret_file.exists():
            s.SECRET_KEY = secret_file.read_text(encoding="utf-8").strip()
        else:
            if not _EPHEMERAL_SECRET:
                _EPHEMERAL_SECRET = secrets.token_urlsafe(48)
            s.SECRET_KEY = _EPHEMERAL_SECRET
            try:
                secret_file.write_text(s.SECRET_KEY, encoding="utf-8")
            except OSError:
                pass
    return s

