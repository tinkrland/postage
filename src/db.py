"""sqlite storage. one file, no server, no ORM.

the schema is deliberately explicit about the address taxonomy: `addresses`
holds identity and routing for the five kinds that resolve to something, and
catch-alls and forward rules live in their own tables because they are domain
policy, not addresses.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

DEFAULT_DB = os.environ.get("POSTAGE_DB", str(Path.home() / ".postage" / "postage.db"))

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tenants (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
  id         TEXT PRIMARY KEY,
  tenant_id  TEXT NOT NULL,
  surface    TEXT NOT NULL,              -- domain_api | dns_api | mail_api
  key_hash   TEXT NOT NULL UNIQUE,
  scopes     TEXT NOT NULL DEFAULT '[]',
  label      TEXT,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS domains (
  id              TEXT PRIMARY KEY,
  tenant_id       TEXT NOT NULL,
  name            TEXT NOT NULL,
  status          TEXT NOT NULL DEFAULT 'pending',
  mode            TEXT NOT NULL DEFAULT 'managed',   -- managed | forward_only | byo_dns
  registrar       TEXT NOT NULL DEFAULT 'spaceship',
  dns_provider    TEXT NOT NULL DEFAULT 'spaceship',
  agent_subdomain TEXT,
  nameservers     TEXT NOT NULL DEFAULT '[]',
  auto_renew      INTEGER NOT NULL DEFAULT 0,
  privacy         TEXT,
  registered_at   TEXT,
  expires_at      TEXT,
  dns_control     INTEGER NOT NULL DEFAULT 0,
  mail_host       TEXT,                              -- the hostname we receive mail on
  zone_serial     INTEGER NOT NULL DEFAULT 1,
  config          TEXT NOT NULL DEFAULT '{}',        -- dmarc policy, mta-sts mode, the rest
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL,
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS dns_policies (
  domain_id          TEXT PRIMARY KEY,
  allowed_types      TEXT NOT NULL DEFAULT '[]',
  allowed_names      TEXT NOT NULL DEFAULT '[]',
  allow_apex         INTEGER NOT NULL DEFAULT 0,
  min_ttl            INTEGER NOT NULL DEFAULT 300,
  max_ttl            INTEGER NOT NULL DEFAULT 86400,
  max_records        INTEGER NOT NULL DEFAULT 50,
  protected_purposes TEXT NOT NULL DEFAULT '["mx","spf","dkim","dmarc","verification"]',
  updated_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_records (
  id           TEXT PRIMARY KEY,
  domain_id    TEXT NOT NULL,
  name         TEXT NOT NULL,
  type         TEXT NOT NULL,
  value        TEXT NOT NULL,
  ttl          INTEGER NOT NULL DEFAULT 3600,
  priority     INTEGER,
  purpose      TEXT NOT NULL DEFAULT 'custom',
  source       TEXT NOT NULL DEFAULT 'postage',   -- postage | api | system
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);

-- identity + routing for the address kinds that resolve to a mailbox
CREATE TABLE IF NOT EXISTS addresses (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL,
  domain_id   TEXT,
  local_part  TEXT NOT NULL,
  address     TEXT NOT NULL,
  kind        TEXT NOT NULL,      -- inbox | alias | relay | masked | temp
  parent_id   TEXT,               -- alias/relay -> the inbox behind them
  destination TEXT,               -- masked -> where replies are delivered
  agent_ref   TEXT,               -- satchel:ava-01 for inboxes
  status      TEXT NOT NULL DEFAULT 'active',  -- active | paused | disabled
  label       TEXT,
  expires_at  TEXT,               -- temps only
  config      TEXT NOT NULL DEFAULT '{}',
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  UNIQUE (tenant_id, address)
);

-- domain or subdomain wide policy for mail that matches no address
-- an inbox may be allowed to send as an alias it owns. never implicit, always a grant:
-- mailcow calls this a sender acl, and without it an alias is receive-only.
-- an address that bounced hard or complained is a fact about the address, so it
-- outlives the message that taught us
CREATE TABLE IF NOT EXISTS suppressions (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL,
  address     TEXT NOT NULL,
  reason      TEXT NOT NULL,      -- hard_bounce | complaint | manual
  detail      TEXT,
  source      TEXT,
  created_at  TEXT NOT NULL,
  UNIQUE (tenant_id, address)
);

CREATE TABLE IF NOT EXISTS send_as (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL,
  inbox_id    TEXT NOT NULL,      -- who authenticates
  address_id  TEXT NOT NULL,      -- what they may put in MAIL FROM
  created_at  TEXT NOT NULL,
  UNIQUE (tenant_id, inbox_id, address_id)
);

CREATE TABLE IF NOT EXISTS catch_alls (
  id         TEXT PRIMARY KEY,
  domain_id  TEXT NOT NULL,
  scope      TEXT NOT NULL DEFAULT 'domain',  -- domain | subdomain
  subdomain  TEXT,
  action     TEXT NOT NULL DEFAULT 'forward', -- forward | relay_to_inbox | temp | drop
  target     TEXT,
  enabled    INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- per-address or domain-wide forwarding of matched mail to somewhere else
CREATE TABLE IF NOT EXISTS forward_rules (
  id          TEXT PRIMARY KEY,
  domain_id   TEXT NOT NULL,
  address_id  TEXT,
  target_kind TEXT NOT NULL DEFAULT 'external_email',  -- external_email | inbox | webhook
  target      TEXT NOT NULL,
  match       TEXT NOT NULL DEFAULT '{}',
  enabled     INTEGER NOT NULL DEFAULT 1,
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signatures (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL,
  agent_ref   TEXT,
  name        TEXT NOT NULL,
  html        TEXT NOT NULL,
  text        TEXT NOT NULL,
  is_default  INTEGER NOT NULL DEFAULT 0,
  white_label INTEGER NOT NULL DEFAULT 1,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

-- a webhook is how an agent learns a message arrived without polling. the payload is
-- frozen at enqueue time so a retry tomorrow sends what happened today.
CREATE TABLE IF NOT EXISTS webhook_endpoints (
  id         TEXT PRIMARY KEY,
  tenant_id  TEXT NOT NULL,
  url        TEXT NOT NULL,
  secret     TEXT NOT NULL,
  events     TEXT NOT NULL DEFAULT '["message.received"]',
  label      TEXT,
  status     TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  disabled_at TEXT
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id            TEXT PRIMARY KEY,
  tenant_id     TEXT NOT NULL,
  endpoint_id   TEXT NOT NULL,
  event         TEXT NOT NULL,
  message_id    TEXT,
  payload       TEXT NOT NULL,
  status        TEXT NOT NULL DEFAULT 'pending',   -- pending | delivered | failed | dead
  attempts      INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT,
  last_error    TEXT,
  last_status   INTEGER,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS webhook_due ON webhook_deliveries (status, next_attempt_at);

CREATE TABLE IF NOT EXISTS threads (
  id              TEXT PRIMARY KEY,
  tenant_id       TEXT NOT NULL,
  address_id      TEXT,
  counterparty    TEXT,
  subject         TEXT,
  last_message_at TEXT,
  message_count   INTEGER NOT NULL DEFAULT 0,
  created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
  id              TEXT PRIMARY KEY,
  tenant_id       TEXT NOT NULL,
  thread_id       TEXT,
  address_id      TEXT,
  direction       TEXT NOT NULL,
  from_addr       TEXT NOT NULL,
  to_addrs        TEXT NOT NULL DEFAULT '[]',
  cc_addrs        TEXT NOT NULL DEFAULT '[]',
  subject         TEXT,
  text            TEXT,
  html            TEXT,
  message_id      TEXT,
  in_reply_to     TEXT,
  refs            TEXT NOT NULL DEFAULT '[]',
  status          TEXT NOT NULL DEFAULT 'received',
  trust_score     REAL,
  trust_verdict   TEXT,
  extracted       TEXT NOT NULL DEFAULT '{}',
  attachments     TEXT NOT NULL DEFAULT '[]',
  via             TEXT,
  raw             TEXT,
  read_at         TEXT,
  labels          TEXT NOT NULL DEFAULT '[]',
  archived        INTEGER NOT NULL DEFAULT 0,
  created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS messages_inbox ON messages (tenant_id, address_id, created_at);
CREATE INDEX IF NOT EXISTS messages_thread ON messages (thread_id, created_at);

-- an attachment is bytes on disk plus the row that describes them. the row is what an
-- agent reads; the path is what the download endpoint streams.
CREATE TABLE IF NOT EXISTS attachments (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL,
  message_id   TEXT,
  draft_id     TEXT,
  filename     TEXT NOT NULL,
  content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  size         INTEGER NOT NULL DEFAULT 0,
  sha256       TEXT,
  path         TEXT NOT NULL,
  inline       INTEGER NOT NULL DEFAULT 0,
  created_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS attachments_message ON attachments (message_id);

-- a draft is a message that has not happened yet. it is its own row because an agent
-- edits it, a human approves it, and only then does it become a send job.
CREATE TABLE IF NOT EXISTS drafts (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL,
  address_id   TEXT NOT NULL,
  to_addrs     TEXT NOT NULL DEFAULT '[]',
  cc_addrs     TEXT NOT NULL DEFAULT '[]',
  bcc_addrs    TEXT NOT NULL DEFAULT '[]',
  subject      TEXT NOT NULL DEFAULT '',
  text         TEXT NOT NULL DEFAULT '',
  html         TEXT,
  in_reply_to  TEXT,
  refs         TEXT NOT NULL DEFAULT '[]',
  attachments  TEXT NOT NULL DEFAULT '[]',
  scheduled_at TEXT,
  status       TEXT NOT NULL DEFAULT 'draft',   -- draft | sent | discarded
  send_job_id  TEXT,
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);

-- the event log is the polling fallback for an agent that cannot hold a webhook open.
-- one monotonically increasing id per tenant means "give me everything after 41" works.
CREATE TABLE IF NOT EXISTS events (
  seq        INTEGER PRIMARY KEY AUTOINCREMENT,
  id         TEXT NOT NULL UNIQUE,
  tenant_id  TEXT NOT NULL,
  address_id TEXT,
  type       TEXT NOT NULL,
  message_id TEXT,
  thread_id  TEXT,
  payload    TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS events_tenant ON events (tenant_id, seq);

-- an alias usually points at one inbox. a distribution alias points at several, which is
-- the one place where fan-out is the whole point of the address.
CREATE TABLE IF NOT EXISTS alias_targets (
  alias_id   TEXT NOT NULL,
  address_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (alias_id, address_id)
);

CREATE TABLE IF NOT EXISTS send_jobs (
  id              TEXT PRIMARY KEY,
  tenant_id       TEXT NOT NULL,
  address_id      TEXT NOT NULL,
  message_id      TEXT,
  transport       TEXT NOT NULL,
  status          TEXT NOT NULL DEFAULT 'queued',  -- queued|scheduled|review|sent|failed|cancelled
  scheduled_at    TEXT,
  requires_review INTEGER NOT NULL DEFAULT 0,
  approved_at     TEXT,
  idempotency_key TEXT,
  attempts        INTEGER NOT NULL DEFAULT 0,
  last_error      TEXT,
  payload         TEXT NOT NULL DEFAULT '{}',
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL,
  UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS credentials (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL,
  kind        TEXT NOT NULL,
  label       TEXT,
  owner_email TEXT,
  secret      TEXT NOT NULL,     -- never returned by the api
  status      TEXT NOT NULL DEFAULT 'unverified',
  created_at  TEXT NOT NULL,
  verified_at TEXT
);

CREATE TABLE IF NOT EXISTS domain_health (
  domain_id       TEXT PRIMARY KEY,
  mx              TEXT,
  spf             TEXT,
  dkim            TEXT,
  dmarc           TEXT,
  reputation      TEXT NOT NULL DEFAULT 'unknown',
  bounce_rate     REAL NOT NULL DEFAULT 0,
  complaint_rate  REAL NOT NULL DEFAULT 0,
  last_checked_at TEXT
);


-- our own dkim keys: one row per selector, so rotation keeps old mail verifiable
CREATE TABLE IF NOT EXISTS dkim_keys (
  id          TEXT PRIMARY KEY,
  domain_id   TEXT NOT NULL,
  selector    TEXT NOT NULL,
  private_pem TEXT NOT NULL,
  public_pem  TEXT NOT NULL,
  active      INTEGER NOT NULL DEFAULT 1,
  created_at  TEXT NOT NULL,
  UNIQUE (domain_id, selector)
);

-- smtp submission credentials, one per inbox. the password is only ever shown once
CREATE TABLE IF NOT EXISTS app_passwords (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL,
  address_id   TEXT NOT NULL,
  label        TEXT,
  prefix       TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at   TEXT
);

-- outbound delivery attempts, one row per recipient. we retry from here, not in memory
CREATE TABLE IF NOT EXISTS outbound_queue (
  id              TEXT PRIMARY KEY,
  tenant_id       TEXT NOT NULL,
  message_id      TEXT,
  send_job_id     TEXT,
  rcpt            TEXT NOT NULL,
  status          TEXT NOT NULL DEFAULT 'queued',   -- queued | delivered | deferred | bounced
  attempts        INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT,
  mx_host         TEXT,
  last_error      TEXT,
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id         TEXT PRIMARY KEY,
  tenant_id  TEXT NOT NULL,
  actor      TEXT,
  surface    TEXT,
  action     TEXT NOT NULL,
  target     TEXT,
  detail     TEXT NOT NULL DEFAULT '{}',
  at         TEXT NOT NULL
);
"""


# columns added after the first release; create_all cannot add them
_ADDED_COLUMNS = {
    "attachments": {
        "text": "TEXT",
        "text_method": "TEXT",
        "text_chars": "INTEGER NOT NULL DEFAULT 0",
        "text_reason": "TEXT",
        "text_at": "TEXT",
    },
    "domains": {
        "mail_host": "TEXT",
        "zone_serial": "INTEGER NOT NULL DEFAULT 1",
        "config": "TEXT NOT NULL DEFAULT '{}'",
    },
    "messages": {
        "raw": "TEXT",
        "refs": "TEXT NOT NULL DEFAULT '[]'",
        "read_at": "TEXT",
        "labels": "TEXT NOT NULL DEFAULT '[]'",
        "archived": "INTEGER NOT NULL DEFAULT 0",
    },
    "webhook_endpoints": {
        "address_id": "TEXT",
    },
}


def _migrate(conn: sqlite3.Connection) -> None:
    for table, columns in _ADDED_COLUMNS.items():
        have = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        for name, ddl in columns.items():
            if name not in have:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
    conn.commit()


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def connect(path: str | None = None) -> sqlite3.Connection:
    path = path or DEFAULT_DB
    if path != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def jloads(value: Any, fallback: Any = None) -> Any:
    if value in (None, ""):
        return fallback if fallback is not None else {}
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return fallback if fallback is not None else {}


def audit(conn: sqlite3.Connection, tenant_id: str, action: str, *,
          actor: str | None = None, surface: str | None = None,
          target: str | None = None, detail: dict | None = None) -> None:
    conn.execute(
        "INSERT INTO audit_log (id, tenant_id, actor, surface, action, target, detail, at)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (new_id("aud"), tenant_id, actor, surface, action, target, json.dumps(detail or {}), now()),
    )
    conn.commit()
