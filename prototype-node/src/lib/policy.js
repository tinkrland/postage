/**
 * DNS scope engine.
 *
 * Programmatic DNS is dangerous: a naive integration PUTs a full record set and
 * wipes MX, SPF or a verification TXT. So control is granted per domain and
 * narrowed by (a) record type, (b) name/subdomain, (c) TTL bounds, and
 * (d) protected purposes that only the provisioning flow may touch.
 *
 * Every write goes through authorize() before any provider call.
 */
import { j, now } from './db.js';
import { forbidden } from './http.js';

export const PROTECTED_PURPOSES = ['mx', 'spf', 'dkim', 'dmarc', 'verification'];

export const DEFAULT_POLICY = {
  allowed_types: ['A', 'AAAA', 'CNAME', 'TXT', 'MX'],
  allowed_names: ['*'],        // '*' any name, 'agents' exact, 'agents.*' subtree
  allow_apex: false,
  min_ttl: 300,
  max_ttl: 86400,
  max_records: 50,
  protected_purposes: PROTECTED_PURPOSES,
  require_confirmation: false,
};

export function getPolicy(db, domainId) {
  const row = db.prepare(`SELECT * FROM dns_policies WHERE domain_id = ?`).get(domainId);
  if (!row) return { ...DEFAULT_POLICY, domain_id: domainId, defaulted: true };
  return {
    domain_id: row.domain_id,
    allowed_types: j(row.allowed_types_json, []),
    allowed_names: j(row.allowed_names_json, []),
    allow_apex: !!row.allow_apex,
    min_ttl: row.min_ttl,
    max_ttl: row.max_ttl,
    max_records: row.max_records,
    protected_purposes: j(row.protected_purposes, PROTECTED_PURPOSES),
    require_confirmation: !!row.require_confirmation,
    updated_at: row.updated_at,
    defaulted: false,
  };
}

export function setPolicy(db, domainId, patch) {
  const current = getPolicy(db, domainId);
  const next = { ...DEFAULT_POLICY, ...current, ...patch };
  db.prepare(
    `INSERT INTO dns_policies
       (domain_id, allowed_types_json, allowed_names_json, allow_apex, min_ttl, max_ttl, max_records, protected_purposes, require_confirmation, updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,?)
     ON CONFLICT(domain_id) DO UPDATE SET
       allowed_types_json=excluded.allowed_types_json,
       allowed_names_json=excluded.allowed_names_json,
       allow_apex=excluded.allow_apex,
       min_ttl=excluded.min_ttl,
       max_ttl=excluded.max_ttl,
       max_records=excluded.max_records,
       protected_purposes=excluded.protected_purposes,
       require_confirmation=excluded.require_confirmation,
       updated_at=excluded.updated_at`
  ).run(
    domainId,
    JSON.stringify(next.allowed_types ?? DEFAULT_POLICY.allowed_types),
    JSON.stringify(next.allowed_names ?? DEFAULT_POLICY.allowed_names),
    next.allow_apex ? 1 : 0,
    next.min_ttl ?? DEFAULT_POLICY.min_ttl,
    next.max_ttl ?? DEFAULT_POLICY.max_ttl,
    next.max_records ?? DEFAULT_POLICY.max_records,
    JSON.stringify(next.protected_purposes ?? PROTECTED_PURPOSES),
    next.require_confirmation ? 1 : 0,
    now()
  );
  return getPolicy(db, domainId);
}

/** 'ava.agents' relative to 'example.com' -> 'ava.agents'; 'example.com' -> '' */
export function relativeName(fqdn, domainName) {
  const n = String(fqdn || '').toLowerCase().replace(/\.$/, '');
  const d = String(domainName).toLowerCase();
  if (n === d || n === '') return '';
  if (n.endsWith('.' + d)) return n.slice(0, -(d.length + 1));
  return n; // out-of-zone; will fail the check
}

export function nameMatches(allowed, rel) {
  return allowed.some((entryRaw) => {
    const entry = String(entryRaw).toLowerCase().replace(/\.$/, '');
    if (entry === '*') return true;
    if (entry.endsWith('.*')) {
      const base = entry.slice(0, -2);
      return rel === base || rel.endsWith('.' + base);
    }
    return rel === entry;
  });
}

/**
 * Pure decision function. Returns {allowed, code, reason, normalized}.
 * `existing` is the current record when updating/deleting.
 */
export function authorize(policy, domain, record, { existing = null, recordCount = 0 } = {}) {
  const rawName = String(record.name ?? existing?.name ?? '').toLowerCase().replace(/\.$/, '');
  const zone = String(domain.name).toLowerCase();
  const type = String(record.type ?? existing?.type ?? '').toUpperCase();
  const ttl = Number(record.ttl ?? existing?.ttl ?? 3600);
  const purpose = record.purpose ?? existing?.purpose ?? 'custom';

  if (!domain.dns_control) {
    return deny('dns_control_disabled', 'Programmatic DNS control is switched off for this domain');
  }

  // Classify the name: apex, relative label, subdomain of the zone, or foreign.
  let rel;
  if (rawName === '' || rawName === '@' || rawName === zone) rel = '';
  else if (rawName.endsWith('.' + zone)) rel = rawName.slice(0, -(zone.length + 1));
  else if (!rawName.includes('.')) rel = rawName;
  else return deny('out_of_zone', `Name ${rawName} is outside ${zone}`);

  if (rel === '' && !policy.allow_apex) {
    return deny('apex_locked', 'Apex records are reserved; use a subdomain');
  }
  if (rel !== '' && !nameMatches(policy.allowed_names, rel)) {
    return deny('name_not_allowed', `Name "${rel}" is outside the allowed scope`, {
      allowed_names: policy.allowed_names,
    });
  }
  if (!policy.allowed_types.includes(type)) {
    return deny('type_not_allowed', `Record type ${type} is not in the allowed set`, {
      allowed_types: policy.allowed_types,
    });
  }
  if (ttl < policy.min_ttl || ttl > policy.max_ttl) {
    return deny('ttl_out_of_range', `TTL must be between ${policy.min_ttl} and ${policy.max_ttl}`, { ttl });
  }
  if (purpose !== 'custom' && policy.protected_purposes.includes(purpose)) {
    return deny('protected_purpose', `Records with purpose "${purpose}" are managed by the provisioning flow`);
  }
  if (existing && existing.source === 'system') {
    return deny('system_record', 'Record was created by provisioning and cannot be changed here');
  }
  if (!existing && recordCount >= policy.max_records) {
    return deny('record_cap', `Record cap of ${policy.max_records} reached for this domain`);
  }
  return { allowed: true, code: 'ok', normalized: { name: rel || '@', type, ttl, purpose } };
}

function deny(code, reason, detail) {
  return { allowed: false, code, reason, detail: detail ?? null };
}

export function assertAuthorized(policy, domain, record, opts) {
  const decision = authorize(policy, domain, record, opts);
  if (!decision.allowed) {
    throw forbidden(decision.reason, { code: decision.code, ...(decision.detail || {}) });
  }
  return decision;
}
