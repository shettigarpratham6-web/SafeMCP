
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):

    notion_token: str

    # Write operations are disabled by default
    allow_write_operations: bool = False

    # Security audit log location
    audit_log_path: str = "logs/security_audit.jsonl"

    # Persistent approval storage & expiry
    approval_db_path: str = "logs/approvals.db"
    approval_expiry_minutes: int = 10

    # Per-client rate limiting
    rate_limit_max_requests: int = 60
    rate_limit_window_seconds: int = 60

    # Phase 3: Policy & Authorization configuration
    policy_config_path: str | None = None
    allow_search_pages: bool = True
    allow_get_page_content: bool = True
    allow_create_page: bool = True
    allow_update_page: bool = True
    default_client_role: str = "reader"
    client_roles: dict[str, str] = Field(default_factory=dict)
    client_permissions: dict[str, list[str]] = Field(default_factory=dict)

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()
