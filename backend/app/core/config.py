from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "SecureScan"
    APP_ENV: str = "development"
    DEBUG: bool = False

    DATABASE_URL: str = "postgresql+psycopg://developer:securescan_dev_pw@127.0.0.1:5432/securescan"
    TEST_DATABASE_URL: str = "postgresql+psycopg://developer:securescan_dev_pw@127.0.0.1:5432/securescan_test"

    REDIS_URL: str = "redis://127.0.0.1:6379/0"
    CELERY_BROKER_URL: str = "redis://127.0.0.1:6379/1"
    CELERY_RESULT_BACKEND: str = "redis://127.0.0.1:6379/2"

    JWT_SECRET_KEY: str = "dev-insecure-change-me-in-production-32bytes-min"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    SECURESCAN_ENCRYPTION_KEY: str = ""

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # SSRF & target safety controls
    ALLOW_LOCAL_SCAN_TARGETS: bool = False
    LOCAL_SCAN_ALLOWLIST: str = "127.0.0.1,localhost"

    # OWASP ZAP integration
    ZAP_BASE_URL: str = "http://127.0.0.1:8090"
    ZAP_API_KEY: str = ""
    ZAP_REQUEST_TIMEOUT: int = 30
    ZAP_SCAN_TIMEOUT: int = 1800
    ZAP_SH_PATH: str = "/home/developer/tools/ZAP_2.17.1/zap.sh"
    ZAP_ENABLE_AJAX_SPIDER: bool = True

    # Operational notifications & retention
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_EMAIL: str = "securescan@localhost"
    DEFAULT_RETENTION_DAYS: int = 365

    # Execution bounds
    DEFAULT_MAX_CRAWL_DEPTH: int = 3
    DEFAULT_MAX_PAGES: int = 100
    DEFAULT_RATE_LIMIT_RPS: float = 5.0
    MAX_UPLOAD_ARCHIVE_MB: int = 25
    REPORTS_DIR: str = str(ROOT_DIR / "reports_output")
    UPLOADS_DIR: str = str(ROOT_DIR / "uploads")

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def local_allowlist_hosts(self) -> List[str]:
        return [h.strip().lower() for h in self.LOCAL_SCAN_ALLOWLIST.split(",") if h.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
