"""Application configuration loaded from server-side environment variables."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed settings for VeriGuild backend."""

    model_config = SettingsConfigDict(
        env_file="../.env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "VeriGuild API"
    api_prefix: str = "/api"
    database_url: str = "sqlite:///./veriguild.db"
    gemini_api_key: str = ""
    operator_token: str = Field(
        default="veriguild-local-operator-token",
        validation_alias="VERIGUILD_OPERATOR_TOKEN",
    )
    demo_mode: bool = True
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:8000"
    ip_hash_salt: str = "veriguild-local-salt"

    @property
    def cors_origins(self) -> list[str]:
        """Return explicit CORS origin allowlist."""
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
