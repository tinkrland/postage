/**
 * postage — persistence layer
 * Node's built-in SQLite (node:sqlite). No external dependencies.
 */
import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const SCHEMA = `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tenants (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  created_at  TEXT NOT NULL
);

-- A satchel agent identity (satchel:ava-01). Postage hangs addresses off these.
CREATE TABLE IF NOT EXISTS agents (
  id            TEXT PRIMARY KEY,
  tenant_id     TEXT NOT NULL REFERENCES tenants(id),
  ref           TEXT NOT NULL UNIQUE,
  display_name  TEXT NOT NULL,
  role          TEXT,
  brand_json    TEXT NOT NULL DEFAULT '{}',
  created_at    TEXT NOT NULL
);

-- Separate API surfaces get separate keys: domain_api, dns_api, mail_api.
CREATE TABLE IF NOT EXISTS api_keys (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL REFERENCES tenants(id),
  surface      TEXT NOT NULL,
  prefix       TEXT NOT NULL,
  key_hash     TEXT NOT NULL UNIQUE,
  scopes_json  TEXT NOT NULL DEFAULT '[]',
  label        TEXT,
  created_at   TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at   TEXT
);

CREATE TABLE IF NOT EXISTS domains (
  id               TEXT PRIMARY KEY,
  tenant_id        TEXT NOT NULL REFERENCES tenants(id),
  name             TEXT NOT NULL,
  status           TEXT NOT NULL DEFAULT 'pending',
  -- managed | forward_only | byo_dns
  mode             TEXT NOT NULL DEFAULT 'managed',
  registrar        TEXT NOT NULL DEFAULT 'spaceship',
  registrar_ref    TEXT,
  dns_provider     TEXT NOT NULL DEFAULT 'spaceship',
  dns_zone_ref     TEXT,
  nameservers_json TEXT NOT NULL DEFAULT '[]',
  agent_subdomain  TEXT,
  auto_renew       INTEGER NOT NULL DEFAULT 0,
  privacy_level    TEXT,
  registered_at    TEXT,
  expires_at       TEXT,
  dns_control      INTEGER NOT NULL DEFAULT 0,
  created_at       TEXT NOT NULL,
  updated_at       TEXT NOT NULL,
  UNIQUE (tenant_id, name)
);

-- Scoped programmatic DNS control. One policy row per domain.
CREATE TABLE IF NOT EXISTS dns_policies (
  domain_id            TEXT PRIMARY KEY REFERENCES domains(id),
  allowed_types_json   TEXT NOT NULL DEFAULT '[]',
  allowed_names_json   TEXT NOT NULL DEFAULT '[]',
  allow_apex           INTEGER NOT NULL DEFAULT 0,
  min_ttl              INTEGER NOT NULL DEFAULT 300,
  max_ttl              INTEGER NOT NULL DEFAULT 86400,
  max_records          INTEGER NOT NULL DEFAULT 50,
  protected_purposes   TEXT NOT NULL DEFAULT '["mx","spf","dkim","dmarc","verification"]',
  require_confirmation INTEGER NOT NULL DEFAULT 0,
  updated_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_records (
  id           TEXT PRIMARY KEY,
  domain_id    TEXT NOT NULL REFERENCES domains(id),
  name         TEXT NOT NULL,
  type         TEXT NOT NULL,
  value        TEXT NOT NULL,
  ttl          INTEGER NOT NULL DEFAULT 3600,
  priority     INTEGER,
  purpose      TEXT NOT NULL DEFAULT 'custom',
  source       TEXT NOT NULL DEFAULT 'postage',
  provider_ref TEXT,
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dns_records_domain ON dns_records(domain_id);

-- One table for every address type; kind + parent_id encodes the relationship.
CREATE TABLE IF NOT EXISTS addresses (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL REFERENCES tenants(id),
  domain_id    TEXT REFERENCES domains(id),
  agent_id     TEXT REFERENCES agents(id),
  local_part   TEXT NOT NULL,
  address      TEXT NOT NULL,
  -- inbox | alias | relay | masked | temp
  kind         TEXT NOT NULL,
  parent_id    TEXT REFERENCES addresses(id),
  status       TEXT NOT NULL DEFAULT 'active',
  provider     TEXT,
  provider_ref TEXT,
  label        TEXT,
  expires_at   TEXT,
  meta_json    TEXT NOT NULL DEFAULT '{}',
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_addresses_addr ON addresses(tenant_id, address);
CREATE INDEX IF NOT EXISTS idx_addresses_agent ON addresses(agent_id);

CREATE TABLE IF NOT EXISTS forward_rules (
  id           TEXT PRIMARY KEY,
  domain_id    TEXT NOT NULL REFERENCES domains(id),
  address_id   TEXT REFERENCES addresses(id),
  target_kind  TEXT NOT NULL DEFAULT 'inbox',   -- inbox | external_email | webhook | agent
  target       TEXT NOT NULL,
  match_json   TEXT NOT NULL DEFAULT '{}',
  enabled      INTEGER NOT NULL DEFAULT 1,
  created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS catch_alls (
  domain_id   TEXT PRIMARY KEY REFERENCES domains(id),
  action      TEXT NOT NULL DEFAULT 'forward',  -- forward | relay_to_inbox | temp | drop
  target      TEXT,
  enabled     INTEGER NOT NULL DEFAULT 0,
  updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signatures (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL REFERENCES tenants(id),
  agent_id    TEXT,
  name        TEXT NOT NULL,
  html        TEXT NOT NULL,
  text        TEXT NOT NULL,
  is_default  INTEGER NOT NULL DEFAULT 0,
  white_label INTEGER NOT NULL DEFAULT 1,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threads (
  id              TEXT PRIMARY KEY,
  tenant_id       TEXT NOT NULL REFERENCES tenants(id),
  address_id      TEXT REFERENCES addresses(id),
  subject         TEXT,
  last_message_at TEXT,
  message_count   INTEGER NOT NULL DEFAULT 0,
  created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
  id              TEXT PRIMARY KEY,
  tenant_id       TEXT NOT NULL REFERENCES tenants(id),
  thread_id       TEXT REFERENCES threads(id),
  address_id      TEXT REFERENCES addresses(id),
  direction       TEXT NOT NULL,                -- inbound | outbound
  from_addr       TEXT NOT NULL,
  to_json         TEXT NOT NULL DEFAULT '[]',
  cc_json         TEXT NOT NULL DEFAULT '[]',
  subject         TEXT,
  text            TEXT,
  html            TEXT,
  message_id      TEXT,
  in_reply_to     TEXT,
  status          TEXT NOT NULL DEFAULT 'received',
  injection_score REAL,
  attachments_json TEXT NOT NULL DEFAULT '[]',
  via             TEXT,                         -- which adapter carried it
  created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(thread_id);
CREATE INDEX IF NOT EXISTS idx_messages_address ON messages(address_id);

CREATE TABLE IF NOT EXISTS send_jobs (
  id               TEXT PRIMARY KEY,
  tenant_id        TEXT NOT NULL REFERENCES tenants(id),
  address_id       TEXT NOT NULL REFERENCES addresses(id),
  message_id       TEXT,
  transport        TEXT NOT NULL,
  status           TEXT NOT NULL DEFAULT 'queued', -- queued | scheduled | review | sent | failed | cancelled
  scheduled_at     TEXT,
  requires_review  INTEGER NOT NULL DEFAULT 0,
  approved_at      TEXT,
  approved_by      TEXT,
  idempotency_key  TEXT,
  attempts         INTEGER NOT NULL DEFAULT 0,
  last_error       TEXT,
  payload_json     TEXT NOT NULL DEFAULT '{}',
  created_at       TEXT NOT NULL,
  updated_at       TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_send_jobs_idem ON send_jobs(tenant_id, idempotency_key);

-- BYO accounts: gmail_oauth, gmail_smtp, outlook_smtp, resend, spaceship, cloudflare, porkbun
CREATE TABLE IF NOT EXISTS provider_credentials (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL REFERENCES tenants(id),
  kind         TEXT NOT NULL,
  label        TEXT,
  owner_email  TEXT,
  secret_ref   TEXT NOT NULL,
  scopes_json  TEXT NOT NULL DEFAULT '[]',
  status       TEXT NOT NULL DEFAULT 'unverified',
  created_at   TEXT NOT NULL,
  verified_at  TEXT
);

CREATE TABLE IF NOT EXISTS domain_health (
  domain_id       TEXT PRIMARY KEY REFERENCES domains(id),
  spf             TEXT,
  dkim            TEXT,
  dmarc           TEXT,
  mx              TEXT,
  bounce_rate     REAL NOT NULL DEFAULT 0,
  complaint_rate  REAL NOT NULL DEFAULT 0,
  reputation      TEXT NOT NULL DEFAULT 'unknown',
  last_checked_at TEXT
);

CREATE TABLE IF NOT EXISTS async_ops (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL,
  kind        TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'pending',
  detail_json TEXT NOT NULL DEFAULT '{}',
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL,
  actor       TEXT,
  surface     TEXT,
  action      TEXT NOT NULL,
  target      TEXT,
  detail_json TEXT NOT NULL DEFAULT '{}',
  at          TEXT NOT NULL
);
`;

export function openDb(path = ':memory:') {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(SCHEMA);
  return db;
}

export const now = () => new Date().toISOString();

let counter = 0;
export function id(prefix) {
  counter = (counter + 1) % 1296;
  const t = Date.now().toString(36);
  const r = Math.floor(Math.random() * 1e6).toString(36).padStart(4, '0');
  return `${prefix}_${t}${counter.toString(36)}${r}`;
}

export function j(v, fallback = {}) {
  if (v == null || v === '') return fallback;
  try { return JSON.parse(v); } catch { return fallback; }
}

export function audit(db, { tenantId, actor, surface, action, target, detail = {} }) {
  db.prepare(
    `INSERT INTO audit_log (id, tenant_id, actor, surface, action, target, detail_json, at)
     VALUES (?,?,?,?,?,?,?,?)`
  ).run(id('aud'), tenantId, actor ?? null, surface ?? null, action, target ?? null, JSON.stringify(detail), now());
}
