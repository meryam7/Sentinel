from functools import lru_cache
from pathlib import Path

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_SECRET = "development-only-secret-change-me-0000000000"  # noqa: S105


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: str = "development"
    database_url: str = "postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinel"
    # Empty means single-process mode: background work runs in a thread and pub/sub stays in memory.
    redis_url: str = ""

    secret_key: str = DEV_SECRET
    # Signs stored model artifacts. Falls back to secret_key.
    model_signing_key: str = ""
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    cookie_secure: bool = False
    allow_registration: bool = True
    cors_origins: str = ""
    # Name of a header that the hosting platform always overwrites with the visitor's address, such as
    # CF-Connecting-IP. Leave it empty unless every request passes through that platform: clients could forge it.
    client_ip_header: str = ""
    # Folder with the built interface. Set it to serve the interface and the API from one process.
    static_dir: Path | None = None

    # Outgoing e-mail, used only for password reset codes. See "E-mail" in the README.
    # Set one key. Resend is used when both are set.
    resend_api_key: str = ""
    brevo_api_key: str = ""
    mail_from: str = ""

    upload_dir: Path = Path("var/uploads")
    max_upload_mb: int = 25
    max_records_per_file: int = 250_000
    max_line_length: int = 16_384

    rate_limit_enabled: bool = True
    api_rate_per_minute: int = 300
    login_rate_per_minute: int = 10
    upload_rate_per_hour: int = 60

    @field_validator("database_url")
    @classmethod
    def _psycopg3(cls, v: str) -> str:
        for prefix in ("postgresql://", "postgres://"):
            if v.startswith(prefix):
                return "postgresql+psycopg://" + v[len(prefix):]
        return v

    @model_validator(mode="after")
    def _production_guards(self):
        if len(self.secret_key) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters")
        if self.environment == "production" and self.secret_key == DEV_SECRET:
            raise ValueError("Set a unique SECRET_KEY in production")
        return self

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def mail_enabled(self) -> bool:
        return bool(self.resend_api_key.strip() or (self.brevo_api_key.strip() and self.mail_from.strip()))

    @property
    def signing_key(self) -> bytes:
        return (self.model_signing_key or self.secret_key).encode()


@lru_cache
def get_settings() -> Settings:
    return Settings()
