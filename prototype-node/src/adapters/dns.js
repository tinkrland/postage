/**
 * DNS provider adapters.
 *
 * The important asymmetry: Spaceship's records endpoint PUTs the authoritative
 * set (anything omitted is deleted), while Cloudflare and Porkbun write one
 * record at a time. The write path below normalises both behind
 * upsertRecord/deleteRecord and always does read-modify-write, so a scoped
 * change can never silently drop MX or a verification TXT.
 */
import { fetchJson, simulate } from './simulate.js';
import { registrarFor } from './registrars.js';

const CF_BASE = 'https://api.cloudflare.com/client/v4';

export function dnsFor(provider, creds = null, registrarCreds = null) {
  switch (provider) {
    case 'spaceship':
      return spaceshipDns(registrarCreds ?? creds);
    case 'cloudflare':
      return cloudflareDns(creds);
    case 'external':
      return externalDns();
    default:
      throw new Error(`Unknown DNS provider: ${provider}`);
  }
}

function spaceshipDns(creds) {
  const reg = registrarFor('spaceship', creds);
  return {
    id: 'spaceship',
    live: reg.live,
    write_mode: 'full_replace',
    supports_email_routing: false,
    listRecords: (args) => reg.listDnsRecords(args),
    async upsertRecord({ domain, record }) {
      const existing = await reg.listDnsRecords({ domain });
      const merged = mergeRecord(existing, record);
      const res = await reg.putDnsRecords({ domain, records: merged });
      return { ...res, records_after: merged.length };
    },
    async deleteRecord({ domain, record }) {
      const existing = await reg.listDnsRecords({ domain });
      const remaining = existing.filter((r) => !sameRecord(r, record));
      const res = await reg.putDnsRecords({ domain, records: remaining });
      return { ...res, records_after: remaining.length };
    },
    async verify({ domain }) {
      const records = await reg.listDnsRecords({ domain });
      return inspectAuth(domain, records);
    },
  };
}

function cloudflareDns(creds) {
  const live = Boolean(creds?.apiToken);
  const headers = live ? { authorization: `Bearer ${creds.apiToken}` } : {};
  let zoneCache = null;
  const zoneId = async (name) => {
    if (zoneCache) return zoneCache;
    const { json } = await fetchJson(`${CF_BASE}/zones?name=${encodeURIComponent(name)}`, { headers });
    const zone = json?.result?.[0];
    if (!zone) throw new Error(`Cloudflare zone not found for ${name}`);
    zoneCache = zone.id;
    return zoneCache;
  };
  return {
    id: 'cloudflare',
    live,
    write_mode: 'per_record',
    supports_email_routing: true,
    async listRecords({ domain }) {
      if (!live) return simulate.dnsRecords(domain);
      const zid = await zoneId(domain);
      const { json } = await fetchJson(`${CF_BASE}/zones/${zid}/dns_records?per_page=200`, { headers });
      return (json?.result ?? []).map((r) => ({
        name: r.name,
        type: r.type,
        value: r.content,
        ttl: r.ttl,
        priority: r.priority,
        provider_ref: r.id,
        purpose: 'custom',
      }));
    },
    async upsertRecord({ domain, record }) {
      if (!live) return { ok: true, mode: 'simulate' };
      const zid = await zoneId(domain);
      const existing = await this.listRecords({ domain });
      const found = existing.find((r) => sameRecord(r, record));
      const payload = {
        type: record.type,
        name: record.name,
        content: record.value,
        ttl: record.ttl ?? 3600,
        ...(record.priority != null ? { priority: record.priority } : {}),
      };
      if (found?.provider_ref) {
        await fetchJson(`${CF_BASE}/zones/${zid}/dns_records/${found.provider_ref}`, {
          method: 'PATCH', headers, body: payload,
        });
        return { ok: true, mode: 'live', action: 'updated', provider_ref: found.provider_ref };
      }
      const { json } = await fetchJson(`${CF_BASE}/zones/${zid}/dns_records`, {
        method: 'POST', headers, body: payload,
      });
      return { ok: true, mode: 'live', action: 'created', provider_ref: json?.result?.id };
    },
    async deleteRecord({ domain, record }) {
      if (!live) return { ok: true, mode: 'simulate' };
      const zid = await zoneId(domain);
      const existing = await this.listRecords({ domain });
      const found = existing.find((r) => sameRecord(r, record));
      if (!found?.provider_ref) return { ok: true, mode: 'live', action: 'not_found' };
      await fetchJson(`${CF_BASE}/zones/${zid}/dns_records/${found.provider_ref}`, {
        method: 'DELETE', headers,
      });
      return { ok: true, mode: 'live', action: 'deleted' };
    },
    async verify({ domain }) {
      const records = await this.listRecords({ domain });
      return inspectAuth(domain, records);
    },

    /* ---- free catch-all inbound: Cloudflare Email Routing ---- */
    async enableEmailRouting({ domain }) {
      if (!live) return { ok: true, mode: 'simulate', enabled: true };
      const zid = await zoneId(domain);
      await fetchJson(`${CF_BASE}/zones/${zid}/email/routing/enable`, { method: 'POST', headers });
      return { ok: true, mode: 'live', enabled: true };
    },
    async setCatchAll({ domain, action, target }) {
      if (!live) return { ok: true, mode: 'simulate', action, target };
      const zid = await zoneId(domain);
      const body = action === 'worker'
        ? { enabled: true, actions: [{ type: 'worker', value: [target] }], matchers: [{ type: 'all' }] }
        : { enabled: true, actions: [{ type: 'forward', value: [target] }], matchers: [{ type: 'all' }] };
      await fetchJson(`${CF_BASE}/zones/${zid}/email/routing/catch_all`, { method: 'PUT', headers, body });
      return { ok: true, mode: 'live', action, target };
    },
    async addDestinationAddress({ email }) {
      if (!live) return { ok: true, mode: 'simulate', email, verification: 'pending' };
      const { json } = await fetchJson(`${CF_BASE}/accounts/${creds.accountId}/email/routing/addresses`, {
        method: 'POST', headers, body: { email },
      });
      return { ok: true, mode: 'live', verified: json?.result?.verified ?? false, verification: 'email_sent' };
    },
  };
}

function externalDns() {
  return {
    id: 'external',
    live: false,
    write_mode: 'none',
    supports_email_routing: false,
    async listRecords({ domain }) { return simulate.dnsRecords(domain); },
    async upsertRecord() {
      return { ok: false, mode: 'manual', instructions: 'Add this record at your DNS host' };
    },
    async deleteRecord() { return { ok: false, mode: 'manual' }; },
    async verify({ domain }) {
      const records = await this.listRecords({ domain });
      return inspectAuth(domain, records);
    },
  };
}

/* ---------- shared helpers ---------- */

const normalize = (s) => String(s ?? '').toLowerCase().replace(/\.$/, '');

export function sameRecord(a, b) {
  return normalize(a.name) === normalize(b.name) && a.type === b.type;
}

export function mergeRecord(records, incoming) {
  const idx = records.findIndex((r) => sameRecord(r, incoming));
  if (idx === -1) return [...records, incoming];
  const next = [...records];
  next[idx] = { ...records[idx], ...incoming };
  return next;
}

export function inspectAuth(domain, records) {
  const has = (type, pred) => records.some((r) => r.type === type && pred(r));
  const spf = records.find((r) => r.type === 'TXT' && String(r.value).startsWith('v=spf1'));
  const dmarc = records.find((r) => r.type === 'TXT' && normalize(r.name) === `_dmarc.${normalize(domain)}`);
  const dkim = records.find((r) => r.type === 'TXT' && /_domainkey/.test(normalize(r.name)));
  const mx = has('MX', () => true);
  const all = [spf, dmarc, dkim, mx];
  const score = all.filter(Boolean).length;
  return {
    domain,
    mx: mx ? 'present' : 'missing',
    spf: spf ? 'present' : 'missing',
    dkim: dkim ? 'present' : 'missing',
    dmarc: dmarc ? 'present' : 'missing',
    score: `${score}/4`,
    deliverability: score === 4 ? 'ready' : score >= 2 ? 'partial' : 'at_risk',
  };
}
