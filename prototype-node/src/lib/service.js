/**
 * Service layer: the parts of postage that are product logic rather than
 * provider plumbing.
 */
import { id, now, j } from './db.js';
import { notFound, bad, conflict } from './http.js';
import { getPolicy, setPolicy, DEFAULT_POLICY } from './policy.js';
import { registrarFor } from '../adapters/registrars.js';
import { dnsFor, inspectAuth } from '../adapters/dns.js';
import { outboundTransport, inboundPlan } from '../adapters/mail.js';
import { validLocalPart, validDomain } from './mime.js';

export function getDomain(db, tenantId, key) {
  const row = db.prepare(
    `SELECT * FROM domains WHERE tenant_id = ? AND (id = ? OR name = ?)`
  ).get(tenantId, key, key);
  if (!row) throw notFound(`No domain ${key}`);
  return row;
}

export function serializeDomain(db, row) {
  const policy = getPolicy(db, row.id);
  const health = db.prepare(`SELECT * FROM domain_health WHERE domain_id = ?`).get(row.id);
  const addresses = db.prepare(
    `SELECT kind, COUNT(*) AS n FROM addresses WHERE domain_id = ? GROUP BY kind`
  ).all(row.id);
  return {
    id: row.id,
    name: row.name,
    status: row.status,
    mode: row.mode,
    registrar: row.registrar,
    dns_provider: row.dns_provider,
    nameservers: j(row.nameservers_json, []),
    agent_subdomain: row.agent_subdomain,
    auto_renew: !!row.auto_renew,
    privacy: row.privacy_level,
    registered_at: row.registered_at,
    expires_at: row.expires_at,
    dns_control: !!row.dns_control,
    dns_policy: {
      allowed_types: policy.allowed_types,
      allowed_names: policy.allowed_names,
      allow_apex: policy.allow_apex,
      min_ttl: policy.min_ttl,
      max_ttl: policy.max_ttl,
      max_records: policy.max_records,
      require_confirmation: policy.require_confirmation,
    },
    deliverability: health
      ? {
          spf: health.spf, dkim: health.dkim, dmarc: health.dmarc, mx: health.mx,
          reputation: health.reputation,
          bounce_rate: health.bounce_rate,
          complaint_rate: health.complaint_rate,
          last_checked_at: health.last_checked_at,
        }
      : { reputation: 'unknown', spf: 'unknown', dkim: 'unknown', dmarc: 'unknown', mx: 'unknown' },
    addresses: Object.fromEntries(addresses.map((a) => [a.kind, a.n])),
    inbound_plan: inboundPlan(row),
  };
}

export function registrarCreds(db, tenantId, registrar) {
  const row = db.prepare(
    `SELECT * FROM provider_credentials WHERE tenant_id = ? AND kind = ? AND status != 'revoked' ORDER BY created_at DESC LIMIT 1`
  ).get(tenantId, registrar);
  if (!row) return null;
  return j(row.secret_ref, null); // secret_ref holds a vault reference in production
}

export function dnsProviderCreds(db, tenantId, provider) {
  return registrarCreds(db, tenantId, provider);
}

export function adapterFor(db, tenantId, domain) {
  const registrar = registrarFor(domain.registrar, registrarCreds(db, tenantId, domain.registrar));
  const dns = dnsFor(domain.dns_provider, dnsProviderCreds(db, tenantId, domain.dns_provider),
    registrarCreds(db, tenantId, domain.registrar));
  return { registrar, dns };
}

/** Provisioning record set for a domain. Apex holds MX/SPF/DKIM/DMARC, agents.* holds the alias. */
export function provisioningRecords(domain) {
  const d = domain.name;
  const sub = domain.agent_subdomain || 'agents';
  return [
    { name: d, type: 'MX', value: '10 inbound.postage.email', ttl: 3600, priority: 10, purpose: 'mx', source: 'system' },
    { name: d, type: 'TXT', value: 'v=spf1 include:postage.email ~all', ttl: 3600, purpose: 'spf', source: 'system' },
    { name: `postage._domainkey.${d}`, type: 'TXT', value: 'v=DKIM1; k=rsa; p=SIMULATED', ttl: 3600, purpose: 'dkim', source: 'system' },
    { name: `_dmarc.${d}`, type: 'TXT', value: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@postage.email', ttl: 3600, purpose: 'dmarc', source: 'system' },
    { name: `${sub}.${d}`, type: 'MX', value: '10 inbound.postage.email', ttl: 3600, priority: 10, purpose: 'mx', source: 'system' },
  ];
}

/** Gmail send-as verification TXT + the free-forward recipe's records. */
export function freeForwardRecords(domain, { googleUser }) {
  const d = domain.name;
  return [
    { name: `google._domainkey.${d}`, type: 'TXT', value: 'v=DKIM1; k=rsa; p=SIMULATED_GOOGLE', ttl: 3600, purpose: 'dkim', source: 'system' },
    { name: `_dmarc.${d}`, type: 'TXT', value: 'v=DMARC1; p=none; rua=mailto:dmarc@postage.email', ttl: 3600, purpose: 'dmarc', source: 'system' },
    { name: d, type: 'TXT', value: `v=spf1 include:_spf.google.com ~all`, ttl: 3600, purpose: 'spf', source: 'system' },
    { name: d, type: 'MX', value: `10 mail.${d}`, ttl: 3600, priority: 10, purpose: 'mx', source: 'system' },
  ].map((r) => ({ ...r, note: r.purpose === 'mx' ? `forwarded to ${googleUser}` : undefined }));
}

export function writeRecords(db, domain, records) {
  const stmt = db.prepare(
    `INSERT INTO dns_records (id, domain_id, name, type, value, ttl, priority, purpose, source, created_at, updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)`
  );
  const out = [];
  for (const r of records) {
    const existing = db.prepare(
      `SELECT * FROM dns_records WHERE domain_id = ? AND name = ? AND type = ?`
    ).get(domain.id, r.name, r.type);
    if (existing) {
      db.prepare(`UPDATE dns_records SET value = ?, ttl = ?, priority = ?, purpose = ?, source = ?, updated_at = ? WHERE id = ?`)
        .run(r.value, r.ttl ?? 3600, r.priority ?? null, r.purpose ?? 'custom', r.source ?? 'postage', now(), existing.id);
      out.push({ ...existing, ...r, id: existing.id, action: 'updated' });
    } else {
      const rid = id('rec');
      stmt.run(rid, domain.id, r.name, r.type, r.value, r.ttl ?? 3600, r.priority ?? null,
        r.purpose ?? 'custom', r.source ?? 'postage', now(), now());
      out.push({ id: rid, ...r, action: 'created' });
    }
  }
  return out;
}

export function refreshHealth(db, domain, records) {
  const report = inspectAuth(domain.name, records.map((r) => ({
    name: r.name, type: r.type, value: r.value,
  })));
  db.prepare(
    `INSERT INTO domain_health (domain_id, spf, dkim, dmarc, mx, bounce_rate, complaint_rate, reputation, last_checked_at)
     VALUES (?,?,?,?,?,?,?,?,?)
     ON CONFLICT(domain_id) DO UPDATE SET
       spf=excluded.spf, dkim=excluded.dkim, dmarc=excluded.dmarc, mx=excluded.mx,
       reputation=excluded.reputation, last_checked_at=excluded.last_checked_at`
  ).run(domain.id, report.spf, report.dkim, report.dmarc, report.mx, 0, 0, report.deliverability, now());
  return report;
}

export function getAgent(db, tenantId, refOrId) {
  const row = db.prepare(
    `SELECT * FROM agents WHERE tenant_id = ? AND (id = ? OR ref = ?)`
  ).get(tenantId, refOrId, refOrId);
  if (!row) throw notFound(`No agent ${refOrId}`);
  return row;
}

export function createAddress(db, { tenantId, domain, agent, localPart, kind, parentId = null, label, expiresAt, addressDomain, meta = {} }) {
  if (!validLocalPart(localPart)) throw bad(`"${localPart}" is not a usable local part`);
  const address = `${localPart}@${addressDomain ?? domain?.name ?? 'postage.email'}`;
  const dupe = db.prepare(`SELECT * FROM addresses WHERE tenant_id = ? AND address = ?`).get(tenantId, address);
  if (dupe) throw conflict(`Address ${address} already exists`, { existing_id: dupe.id, kind: dupe.kind });
  if ((kind === 'alias' || kind === 'relay') && !parentId) {
    throw bad(`A ${kind} needs a parent inbox to point at`);
  }
  if (parentId) {
    const parent = db.prepare(`SELECT * FROM addresses WHERE id = ? AND tenant_id = ?`).get(parentId, tenantId);
    if (!parent) throw notFound(`No parent address ${parentId}`);
    if (parent.kind !== 'inbox') throw bad('Parent must be a true inbox');
  }
  const aid = id('addr');
  db.prepare(
    `INSERT INTO addresses (id, tenant_id, domain_id, agent_id, local_part, address, kind, parent_id, status,
       provider, provider_ref, label, expires_at, meta_json, created_at, updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
  ).run(aid, tenantId, domain?.id ?? null, agent?.id ?? null, localPart, address, kind, parentId, 'active',
    domain?.mode === 'forward_only' ? 'registrar_forward' : 'postage', null, label ?? null,
    expiresAt ?? null, JSON.stringify(meta), now(), now());
  return db.prepare(`SELECT * FROM addresses WHERE id = ?`).get(aid);
}

export function serializeAddress(db, row) {
  const agent = row.agent_id ? db.prepare(`SELECT ref, display_name FROM agents WHERE id = ?`).get(row.agent_id) : null;
  const domain = row.domain_id ? db.prepare(`SELECT name FROM domains WHERE id = ?`).get(row.domain_id) : null;
  const rules = db.prepare(`SELECT * FROM forward_rules WHERE address_id = ?`).all(row.id);
  return {
    id: row.id,
    address: row.address,
    kind: row.kind,
    status: row.status,
    label: row.label,
    agent: agent ? { ref: agent.ref, name: agent.display_name } : null,
    domain: domain?.name ?? null,
    parent_id: row.parent_id,
    provider: row.provider,
    expires_at: row.expires_at,
    meta: j(row.meta_json, {}),
    forwarding: rules.map((r) => ({ id: r.id, target_kind: r.target_kind, target: r.target, enabled: !!r.enabled })),
    created_at: row.created_at,
  };
}

/** Resolve where an inbound message for `address` should actually land. */
export function resolveInbound(db, tenantId, address) {
  const row = db.prepare(`SELECT * FROM addresses WHERE tenant_id = ? AND address = ?`).get(tenantId, address);
  if (!row) {
    const domainName = address.split('@')[1];
    const domain = db.prepare(`SELECT * FROM domains WHERE tenant_id = ? AND name = ?`).get(tenantId, domainName);
    const catchAll = domain ? db.prepare(`SELECT * FROM catch_alls WHERE domain_id = ?`).get(domain.id) : null;
    if (catchAll?.enabled) {
      return {
        matched: 'catch_all',
        action: catchAll.action,
        target: catchAll.target,
        domain_id: domain.id,
      };
    }
    return { matched: 'none', action: 'reject' };
  }
  if (row.status !== 'active') {
    return { matched: 'address', action: 'dropped', reason: `address is ${row.status}`, address_id: row.id };
  }
  const rules = db.prepare(`SELECT * FROM forward_rules WHERE address_id = ? AND enabled = 1`).all(row.id);
  if (row.kind === 'inbox') {
    return { matched: 'inbox', action: 'deliver', address_id: row.id, agent_id: row.agent_id, forward: rules };
  }
  if (row.kind === 'temp' && row.expires_at && new Date(row.expires_at) < new Date()) {
    return { matched: 'temp', action: 'dropped', reason: 'temp mailbox expired', address_id: row.id };
  }
  return {
    matched: row.kind,
    action: 'deliver_via_parent',
    address_id: row.id,
    parent_id: row.parent_id,
    agent_id: row.agent_id,
    forward: rules,
  };
}

/** Which transport sends as this address. */
export function outboundFor(db, tenantId, domain) {
  if (!domain) return outboundTransport('managed');
  if (domain.mode === 'forward_only') {
    const cred = db.prepare(
      `SELECT * FROM provider_credentials WHERE tenant_id = ? AND kind IN ('gmail_smtp','outlook_smtp') AND status = 'verified' ORDER BY created_at DESC LIMIT 1`
    ).get(tenantId);
    if (cred) return { ...outboundTransport(cred.kind, j(cred.secret_ref, null)), credential_id: cred.id };
    return { ...outboundTransport('gmail_smtp', null), note: 'no verified BYO mailbox yet; running in simulate mode' };
  }
  const managed = db.prepare(
    `SELECT * FROM provider_credentials WHERE tenant_id = ? AND kind IN ('resend','cloudflare_email') AND status = 'verified' ORDER BY created_at DESC LIMIT 1`
  ).get(tenantId);
  if (managed) return { ...outboundTransport(managed.kind, j(managed.secret_ref, null)), credential_id: managed.id };
  return outboundTransport('managed');
}

export function ensureDefaultPolicy(db, domainId) {
  const existing = db.prepare(`SELECT domain_id FROM dns_policies WHERE domain_id = ?`).get(domainId);
  if (!existing) setPolicy(db, domainId, DEFAULT_POLICY);
}

export function asyncOp(db, tenantId, kind, detail) {
  const oid = id('op');
  db.prepare(
    `INSERT INTO async_ops (id, tenant_id, kind, status, detail_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?)`
  ).run(oid, tenantId, kind, 'pending', JSON.stringify(detail ?? {}), now(), now());
  return oid;
}

export function setAsyncOp(db, opId, status, detail) {
  db.prepare(`UPDATE async_ops SET status = ?, detail_json = ?, updated_at = ? WHERE id = ?`)
    .run(status, JSON.stringify(detail ?? {}), now(), opId);
  return db.prepare(`SELECT * FROM async_ops WHERE id = ?`).get(opId);
}

export const isEmail = (s) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(s ?? ''));
export { validDomain };
