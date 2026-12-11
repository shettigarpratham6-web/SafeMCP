
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):

    notion_token: str

    # Write operations are disabled by default
    allow_write_operations: bool = False

    # Security audit log location
    audit_log_path: str = "logs/security_audit.jsonl"

    # Per-client rate limiting
    rate_limit_max_requests: int = 60
    rate_limit_window_seconds: int = 60

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()
