# AI Agent Permission Sandbox & Audit

## Overview
Open-source governance layer for AI agents — defines permission boundaries, sandboxes execution, and audits every tool call.

## Architecture

```
┌─────────────┐     ┌──────────────┐     ┌─────────────────┐
│  Agent      │────▶│  Policy      │────▶│  Sandboxed       │
│  Runtime    │     │  Engine      │     │  Execution       │
└─────────────┘     └──────────────┘     └─────────────────┘
                           │                      │
                           ▼                      ▼
                    ┌──────────────┐     ┌─────────────────┐
                    │  Audit Log   │�────│  Restrictions   │
                    │  (SQLite)    │     │  Manager        │
                    └──────────────┘     └─────────────────┘
```

## API Endpoints

- `POST /api/v1/sandbox/run` — Run code/actions within defined policy
- `GET /api/v1/policies` — List all permission policies
- `POST /api/v1/policies` — Create a new permission policy
- `GET /api/v1/audits` — Query audit trail
- `GET /api/v1/audits/export` — Export audit log (CSV/JSON)
- `GET /api/v1/sandbox/status/{session_id}` — Check sandbox session state

## Policy Definition (YAML)

```yaml
policy:
  name: read-only-agent
  version: "1.0"
  filesystem:
    allow_read: ["/workspace"]
    deny_write: ["/workspace", "/etc", "/var"]
  network:
    allow_hosts: ["api.github.com:443", "registry.npmjs.org:443"]
    deny_all_others: true
  commands:
    allow: ["git", "ls", "cat", "grep", "find"]
    deny: ["rm", "curl", "wget", "ssh"]
  max_execution_time: 300
  max_memory_mb: 256
```

## Installation

```bash
pip install agent-sandbox
# Or clone this repo
```

## Quick Start

```python
from agent_sandbox import Sandbox, Policy

policy = Policy.from_yaml("policy.yaml")
sandbox = Sandbox(policy)
result = sandbox.run("import os; print(os.listdir('/workspace'))")
print(result.stdout)
print(result.audit_log)
```

## Audit Log Schema

```sql
CREATE TABLE audit_events (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    action TEXT NOT NULL,
    allowed BOOLEAN NOT NULL,
    reason TEXT,
    metadata TEXT  -- JSON block
);
```

## Risks & Mitigations

| Risk | Mitigation |
|------|-----------|
| Python sandbox bypass via bytecode | Use Bubblewrap/Docker containers in production |
| Audit log tampering | Append-only with hash chain verification |
| Policy definition complexity | Default policy templates + wizard UI |
| False positives blocking legitimate use | Dry-run mode for policy testing |

## License

MIT — see LICENSE.md

## Version

0.1.0 — scaffold build (2026-06-26)
