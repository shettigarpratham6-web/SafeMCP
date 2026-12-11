
from enum import Enum
from datetime import datetime, timezone
from pydantic import BaseModel, Field
from uuid import uuid4


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    FAILED = "FAILED"
    EXECUTED = "EXECUTED"


class ApprovalRequest(BaseModel):
    approval_id: str = Field(default_factory=lambda: str(uuid4()))

    tool_name: str
    arguments: dict
    requester: str = "default"
    requested_action: str = ""

    status: ApprovalStatus = ApprovalStatus.PENDING

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    expires_at: datetime

    reviewed_at: datetime | None = None
