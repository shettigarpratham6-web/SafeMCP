
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):

    notion_token: str

    # Write operations are disabled by default
    allow_write_operations: bool = False

    # Security audit log location
    audit_log_path: str = "logs/security_audit.jsonl"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()
