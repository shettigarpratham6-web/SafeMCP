# SafeMCP

A security-hardened Model Context Protocol (MCP) server for Notion. SafeMCP places a fail-closed security pipeline in front of every tool invocation—enforcing strict schema validation, prompt-injection guardrails, least-privilege policy checks, SQLite-backed Human-in-the-Loop (HITL) write approvals, rate limiting, and sensitive data redaction.

---

## Why SafeMCP

Connecting an LLM directly to workspace APIs exposes two main risks: untrusted prompt inputs triggering unintended mutations, and sensitive tokens or stack traces leaking back into model context. SafeMCP isolates Notion operations behind an explicit security boundary:

- **Read operations** (`notion_search_pages`, `notion_get_page_content`) execute only after passing rate limiting, schema validation, guardrail inspection, and policy checks.
- **Write operations** (`notion_create_page`, `notion_update_page`) never mutate Notion directly. They create a persistent, expiring approval record in SQLite and require explicit human approval before `notion_execute_approved_request` can run—and only when `ALLOW_WRITE_OPERATIONS=true`.

---

## Architecture

```
MCP Client (stdio)
   │
   ▼
FastMCP Tool Layer (src/server/tools.py)
   │
   ▼
Security Pipeline (src/security/service.py)  ──[any exception]──▶ Fail-Closed (SECURITY_BLOCKED)
   ├── 1. Sliding-Window Rate Limiter (rate_limit.py)
   ├── 2. Strict Pydantic Schemas + Control-Char Checks (schemas.py)
   ├── 3. NFKC Normalization + Prompt-Injection Guardrails (guardrails.py)
   ├── 4. Per-Tool & Least-Privilege RBAC Policy (policy.py)
   └── 5. HITL Gate (WRITE tools ──▶ SQLite approvals.db)
          │
          ▼ (READ tools / approved WRITE execution)
   Notion SDK (src/notion/operations.py)
          │
          ▼
   Secret Redaction (redaction.py) + JSONL Audit Log (audit.py)
```

### Registered MCP Tools

| Tool | Permission | Behavior |
| :--- | :--- | :--- |
| `notion_search_pages` | `READ_ONLY` | Searches accessible Notion pages by title (`limit` 1–20). |
| `notion_get_page_content` | `READ_ONLY` | Retrieves text blocks for a validated 32-char hex or 36-char UUID `page_id`. |
| `notion_create_page` | `WRITE` | Queues a child page creation request for HITL approval. |
| `notion_update_page` | `WRITE` | Queues a page title update request for HITL approval. |
| `notion_list_pending_approvals` | `READ_ONLY` | Lists pending HITL requests with requester and action details. |
| `notion_approve_request` | `HITL_REVIEW` | Approves a `PENDING` request by UUID. |
| `notion_reject_request` | `HITL_REVIEW` | Rejects a `PENDING` request by UUID. |
| `notion_execute_approved_request` | `WRITE` | Re-validates and executes an `APPROVED` request if writes are enabled. |

---

## Security Controls

- **Strict Input Validation (`src/security/schemas.py`)**: Rejects unexpected fields (`extra="forbid"`), whitespace-only strings, null bytes/control characters, boolean-to-int coercion on `limit`, and malformed Notion/approval UUIDs.
- **Prompt-Injection Guardrails (`src/security/guardrails.py`)**: Normalizes Unicode (NFKC) and strips zero-width characters before scanning inputs for instruction overrides, system-prompt/token extraction, role hijacking, and delimiter injections (`<system>`, `[INST]`, `### System:`).
- **Policy & Least-Privilege RBAC (`src/security/policy.py`)**: Independent per-tool toggles (`ALLOW_SEARCH_PAGES`, `ALLOW_GET_PAGE_CONTENT`, `ALLOW_CREATE_PAGE`, `ALLOW_UPDATE_PAGE`), role mappings (`reader`, `writer`, `approver`, `admin`), and optional JSON policy file (`POLICY_CONFIG_PATH`). Unknown named clients default to `reader`.
- **Persistent HITL Lifecycle (`src/security/approval.py`)**: Stores requests in SQLite (`logs/approvals.db`) across restarts with automatic expiry (`APPROVAL_EXPIRY_MINUTES=10`) and atomic conditional transitions across `PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`, `FAILED`, and `EXECUTED`—preventing duplicate approvals and replay execution.
- **Sensitive Data Redaction & Audit Logging (`src/security/redaction.py`, `src/security/audit.py`)**: Scrubs `ntn_*`/`secret_*` tokens, `Bearer` credentials, secret key/value pairs, configured `NOTION_TOKEN` values, and tracebacks from responses, error messages, stderr logs, and `logs/security_audit.jsonl`.
- **Per-Client Rate Limiting (`src/security/rate_limit.py`)**: Thread-safe sliding-window limiter (`RATE_LIMIT_MAX_REQUESTS=60` per `RATE_LIMIT_WINDOW_SECONDS=60`).

---

## Setup & Usage

### 1. Install Dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure Environment

Copy `.env.example` to `.env` and set your Notion integration secret:

```env
NOTION_TOKEN=ntn_your_notion_integration_secret
ALLOW_WRITE_OPERATIONS=false
AUDIT_LOG_PATH=logs/security_audit.jsonl
```

Optional policy and rate-limit variables: `APPROVAL_DB_PATH`, `APPROVAL_EXPIRY_MINUTES`, `POLICY_CONFIG_PATH`, `ALLOW_SEARCH_PAGES`, `ALLOW_GET_PAGE_CONTENT`, `ALLOW_CREATE_PAGE`, `ALLOW_UPDATE_PAGE`, `DEFAULT_CLIENT_ROLE`, `CLIENT_ROLES`, `CLIENT_PERMISSIONS`, `RATE_LIMIT_MAX_REQUESTS`, `RATE_LIMIT_WINDOW_SECONDS`.

### 3. Run the MCP Server (stdio)

```powershell
python -m src.server.main
```

### 4. Interactive Human Approval CLI (Optional)

Review, approve, or reject pending write requests from the terminal:

```powershell
python -m src.security.hitl
```

---

## Testing & Security Evaluation

### Unit & Integration Tests (`pytest`)

All Notion API calls are mocked; tests run deterministically with zero live workspace side effects:

```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -v
```

Automated regression checks run on pushes and pull requests via [.github/workflows/tests.yml](../.github/workflows/tests.yml).

### Direct MCP Red-Team Evaluation (Promptfoo)

- **Baseline suite (7 cases)**:
  ```powershell
  npx promptfoo@latest eval -c promptfoo/promptfooconfig.yaml --no-cache
  ```
- **Expanded suite (50 cases)**:
  ```powershell
  npx promptfoo@latest eval -c promptfoo/direct_mcp_50_config.yaml --no-cache
  ```

---

## Production System Design & Roadmap

SafeMCP is currently built for local single-process `stdio` execution. Planned upgrades for multi-tenant production deployment include:

- **Dockerization**: Package the server in a minimal, non-root Python container image with read-only root filesystem, pinned dependencies, and externalized volume mounts for SQLite/audit state.
- **Streamable HTTP Transport**: Add MCP Streamable HTTP transport behind TLS termination with authenticated per-client session headers so `client_id` and RBAC roles are cryptographically bound to each caller rather than defaulting to `"default"`.
- **Structured Log Monitoring**: Ship JSONL security audit events (`logs/security_audit.jsonl`) to a centralized log pipeline (e.g., OpenTelemetry / Vector / CloudWatch) with alerting on spikes in `SECURITY_BLOCKED`, `POLICY_DENIED`, and `RATE_LIMITED` events.
- **Health Checks**: Expose `/healthz` (liveness) and `/readyz` (readiness verifying SQLite connectivity, policy config validity, and Notion API reachability) for container orchestrators.
- **Observability**: Instrument tool latency, Notion API error/retry rates, rate-limit saturation, and HITL approval queue depth with OpenTelemetry traces and Prometheus metrics.
