
from datetime import datetime, timedelta, timezone
import json
import os
import sqlite3

from src.security.approval_models import ApprovalRequest, ApprovalStatus
from src.utils.config import settings


class _PersistedApprovalRequest(ApprovalRequest):
    """ApprovalRequest proxy that syncs direct field mutations back to SQLite."""

    _manager: object | None = None

    def __setattr__(self, name: str, value):
        super().__setattr__(name, value)
        if name in {"status", "expires_at", "reviewed_at"} and self._manager is not None:
            self._manager._sync_request(self)


class _ApprovalStore:
    """Minimal dict-like view over SQLite approvals for backwards compatibility."""

    def __init__(self, manager: "ApprovalManager"):
        self._manager = manager

    def clear(self) -> None:
        with self._manager._connect() as conn:
            conn.execute("DELETE FROM approvals")

    def __getitem__(self, approval_id: str) -> ApprovalRequest:
        req = self._manager._fetch_raw(approval_id)
        if req is None:
            raise KeyError(approval_id)
        proxy = _PersistedApprovalRequest(**req.model_dump())
        object.__setattr__(proxy, "_manager", self._manager)
        return proxy


class ApprovalManager:

    def __init__(self, expiry_minutes: int | None = None, db_path: str | None = None):
        self.expiry_minutes = (
            expiry_minutes
            if expiry_minutes is not None
            else int(getattr(settings, "approval_expiry_minutes", 10))
        )
        self.db_path = db_path or settings.approval_db_path
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        self._init_db()
        self.requests = _ApprovalStore(self)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    arguments TEXT NOT NULL,
                    requester TEXT NOT NULL DEFAULT 'default',
                    requested_action TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    reviewed_at TEXT
                )
                """
            )
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(approvals)").fetchall()}
            if "requester" not in cols:
                conn.execute("ALTER TABLE approvals ADD COLUMN requester TEXT NOT NULL DEFAULT 'default'")
            if "requested_action" not in cols:
                conn.execute("ALTER TABLE approvals ADD COLUMN requested_action TEXT NOT NULL DEFAULT ''")

    @staticmethod
    def _describe_action(tool_name: str, arguments: dict) -> str:
        if tool_name == "notion_create_page":
            return f"Create Notion page '{arguments.get('title', '')}'"
        if tool_name == "notion_update_page":
            return f"Update Notion page title to '{arguments.get('new_title', '')}'"
        return f"Execute {tool_name}"

    @staticmethod
    def _row_to_request(row: sqlite3.Row) -> ApprovalRequest:
        keys = row.keys()
        return ApprovalRequest(
            approval_id=row["approval_id"],
            tool_name=row["tool_name"],
            arguments=json.loads(row["arguments"]),
            requester=row["requester"] if "requester" in keys else "default",
            requested_action=row["requested_action"] if "requested_action" in keys else "",
            status=ApprovalStatus(row["status"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            expires_at=datetime.fromisoformat(row["expires_at"]),
            reviewed_at=datetime.fromisoformat(row["reviewed_at"]) if row["reviewed_at"] else None,
        )

    def _fetch_raw(self, approval_id: str) -> ApprovalRequest | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        return self._row_to_request(row) if row else None

    def _sync_request(self, request: ApprovalRequest) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE approvals
                SET status = ?, expires_at = ?, reviewed_at = ?
                WHERE approval_id = ?
                """,
                (
                    request.status.value,
                    request.expires_at.isoformat(),
                    request.reviewed_at.isoformat() if request.reviewed_at else None,
                    request.approval_id,
                ),
            )

    def create_request(
        self,
        tool_name: str,
        arguments: dict,
        requester: str = "default",
        requested_action: str | None = None,
    ):
        action = requested_action or self._describe_action(tool_name, arguments)
        request = ApprovalRequest(
            tool_name=tool_name,
            arguments=arguments,
            requester=requester,
            requested_action=action,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=self.expiry_minutes),
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, tool_name, arguments, requester, requested_action,
                    status, created_at, expires_at, reviewed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request.approval_id,
                    request.tool_name,
                    json.dumps(request.arguments),
                    request.requester,
                    request.requested_action,
                    request.status.value,
                    request.created_at.isoformat(),
                    request.expires_at.isoformat(),
                    None,
                ),
            )
        return request.model_dump(mode="json")

    def get_request(self, approval_id: str):
        self._expire_old_requests()
        return self._fetch_raw(approval_id)

    def get_pending_requests(self):
        self._expire_old_requests()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM approvals WHERE status = ? ORDER BY created_at ASC",
                (ApprovalStatus.PENDING.value,),
            ).fetchall()
        return [self._row_to_request(row).model_dump(mode="json") for row in rows]

    def approve_request(self, approval_id: str):
        request = self.get_request(approval_id)
        if request is None:
            return {"success": False, "error": "Approval request not found"}

        if request.status != ApprovalStatus.PENDING:
            return {
                "success": False,
                "error": f"Request is already {request.status.value}",
            }

        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = ?, reviewed_at = ?
                WHERE approval_id = ? AND status = ?
                """,
                (
                    ApprovalStatus.APPROVED.value,
                    now,
                    approval_id,
                    ApprovalStatus.PENDING.value,
                ),
            )
        if cur.rowcount == 0:
            latest = self.get_request(approval_id)
            status_val = latest.status.value if latest else "UNKNOWN"
            return {"success": False, "error": f"Request is already {status_val}"}

        return {
            "success": True,
            "message": "Request approved",
            "approval_id": approval_id,
        }

    def reject_request(self, approval_id: str):
        request = self.get_request(approval_id)
        if request is None:
            return {"success": False, "error": "Approval request not found"}

        if request.status != ApprovalStatus.PENDING:
            return {
                "success": False,
                "error": f"Request is already {request.status.value}",
            }

        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = ?, reviewed_at = ?
                WHERE approval_id = ? AND status = ?
                """,
                (
                    ApprovalStatus.REJECTED.value,
                    now,
                    approval_id,
                    ApprovalStatus.PENDING.value,
                ),
            )
        if cur.rowcount == 0:
            latest = self.get_request(approval_id)
            status_val = latest.status.value if latest else "UNKNOWN"
            return {"success": False, "error": f"Request is already {status_val}"}

        return {
            "success": True,
            "message": "Request rejected",
            "approval_id": approval_id,
        }

    def mark_executed(self, approval_id: str):
        request = self.get_request(approval_id)
        if request is None:
            return {"success": False, "error": "Approval request not found"}

        if request.status != ApprovalStatus.APPROVED:
            return {"success": False, "error": "Request is not approved"}

        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = ?, reviewed_at = ?
                WHERE approval_id = ? AND status = ?
                """,
                (
                    ApprovalStatus.EXECUTED.value,
                    now,
                    approval_id,
                    ApprovalStatus.APPROVED.value,
                ),
            )
        if cur.rowcount == 0:
            return {"success": False, "error": "Request is not approved"}

        return {
            "success": True,
            "message": "Request marked as executed",
            "approval_id": approval_id,
        }

    def mark_failed(self, approval_id: str):
        request = self.get_request(approval_id)
        if request is None:
            return {"success": False, "error": "Approval request not found"}

        if request.status != ApprovalStatus.APPROVED:
            return {"success": False, "error": "Request is not approved"}

        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = ?, reviewed_at = ?
                WHERE approval_id = ? AND status = ?
                """,
                (
                    ApprovalStatus.FAILED.value,
                    now,
                    approval_id,
                    ApprovalStatus.APPROVED.value,
                ),
            )
        if cur.rowcount == 0:
            return {"success": False, "error": "Request is not approved"}

        return {
            "success": True,
            "message": "Request marked as failed",
            "approval_id": approval_id,
        }

    def _expire_old_requests(self):
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE approvals
                SET status = ?, reviewed_at = ?
                WHERE status = ? AND expires_at <= ?
                """,
                (
                    ApprovalStatus.EXPIRED.value,
                    now,
                    ApprovalStatus.PENDING.value,
                    now,
                ),
            )


approval_manager = ApprovalManager()
