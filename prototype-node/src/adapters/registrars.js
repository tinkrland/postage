/**
 * Registrar adapters: Spaceship (primary), Porkbun (secondary), and a
 * browser-handoff pseudo-adapter for anything the APIs cannot do (premium
 * names, unsupported TLDs, accounts without API access).
 *
 * Live calls only happen when a secret is present. Otherwise the adapter is in
 * simulate mode and returns deterministic data.
 */
import { fetchJson, simulate } from './simulate.js';

const SPACESHIP_BASE = 'https://spaceship.dev/api/v1';
const PORKBUN_BASE = 'https://api.porkbun.com/api/json/v3';

export function registrarFor(kind, creds = null) {
  switch (kind) {
    case 'spaceship':
      return spaceship(creds);
    case 'porkbun':
      return porkbun(creds);
    case 'manual':
    case 'browser':
      return browserHandoff();
    default:
      throw new Error(`Unknown registrar: ${kind}`);
  }
}

function spaceship(creds) {
  const live = Boolean(creds?.apiKey && creds?.apiSecret);
  const headers = live ? { 'X-Api-Key': creds.apiKey, 'X-Api-Secret': creds.apiSecret } : {};
  return {
    id: 'spaceship',
    live,
    capabilities: {
      register_via_api: true,
      renew: true,
      transfer: true,
      set_nameservers: true,
      dns_records: true,
      dns_write_is_full_replace: true, // Spaceship PUTs the authoritative set
      email_forwarding: 'catch_all_free',
      free_forward_addresses: null, // unlimited catch-all on their mail forwarding
    },
    async checkAvailability(names) {
      if (!live) return names.map((n) => simulate.availability(n));
      const { json } = await fetchJson(`${SPACESHIP_BASE}/domains/available`, {
        method: 'POST',
        headers,
        body: { domains: names },
      });
      return (json?.domains ?? json?.items ?? []).map((d) => ({
        domain: d.domain ?? d.name,
        available: d.available ?? d.isAvailable,
        premium: d.isPremium ?? false,
        price: d.price ?? d.pricing?.price,
        renewal_price: d.renewalPrice ?? d.pricing?.renewalPrice,
        currency: d.currency ?? 'USD',
        price_class: d.priceClass ?? (d.isPremium ? 'premium' : 'standard'),
      }));
    },
    async register({ domain, years = 1, autoRenew = false, contacts, privacy = 'high' }) {
      if (!live) {
        return { accepted: true, opId: simulate.opId('register'), mode: 'simulate' };
      }
      const res = await fetchJson(`${SPACESHIP_BASE}/domains/${encodeURIComponent(domain)}`, {
        method: 'POST',
        headers,
        body: {
          autoRenew,
          years,
          privacyProtection: { level: privacy, userConsent: true },
          contacts: contacts ?? {},
        },
      });
      return {
        accepted: res.status === 202,
        opId: res.headers.get('spaceship-async-operationid') ?? res.json?.operationId,
        mode: 'live',
      };
    },
    async pollOperation(opId) {
      if (!live) return { status: 'success', type: 'domains_Create', simulated: true };
      const { json } = await fetchJson(`${SPACESHIP_BASE}/async-operations/${encodeURIComponent(opId)}`, { headers });
      return json;
    },
    async renew({ domain, years = 1 }) {
      if (!live) return { accepted: true, opId: simulate.opId('renew'), mode: 'simulate' };
      const res = await fetchJson(`${SPACESHIP_BASE}/domains/${encodeURIComponent(domain)}/renew`, {
        method: 'POST',
        headers,
        body: { years },
      });
      return { accepted: res.status === 202, opId: res.headers.get('spaceship-async-operationid'), mode: 'live' };
    },
    async setNameservers({ domain, hosts }) {
      if (!live) return { ok: true, mode: 'simulate', hosts };
      await fetchJson(`${SPACESHIP_BASE}/domains/${encodeURIComponent(domain)}/nameservers`, {
        method: 'PUT',
        headers,
        body: { provider: 'custom', hosts },
      });
      return { ok: true, mode: 'live', hosts };
    },
    async listDnsRecords({ domain }) {
      if (!live) return simulate.dnsRecords(domain);
      const { json } = await fetchJson(`${SPACESHIP_BASE}/domains/${encodeURIComponent(domain)}/records`, { headers });
      return (json?.items ?? []).map((r) => ({
        name: r.name,
        type: r.type,
        value: r.address ?? r.value ?? r.cname ?? r.content,
        ttl: r.ttl,
        priority: r.priority,
        purpose: 'custom',
      }));
    },
    // Spaceship deletes anything omitted, so callers must pass the full set.
    async putDnsRecords({ domain, records }) {
      if (!live) return { ok: true, mode: 'simulate', count: records.length };
      await fetchJson(`${SPACESHIP_BASE}/domains/${encodeURIComponent(domain)}/records`, {
        method: 'PUT',
        headers,
        body: {
          items: records.map((r) => ({
            type: r.type,
            name: r.name,
            address: r.value,
            ttl: r.ttl,
            ...(r.priority != null ? { priority: r.priority } : {}),
          })),
        },
      });
      return { ok: true, mode: 'live', count: records.length };
    },
  };
}

function porkbun(creds) {
  const live = Boolean(creds?.apiKey && creds?.secretApiKey);
  const auth = live ? { apikey: creds.apiKey, secretapikey: creds.secretApiKey } : {};
  const call = async (path, body = {}) => {
    const { json } = await fetchJson(`${PORKBUN_BASE}${path}`, { method: 'POST', body: { ...auth, ...body } });
    if (json?.status === 'ERROR') throw new Error(json.message || 'Porkbun error');
    return json;
  };
  return {
    id: 'porkbun',
    live,
    capabilities: {
      register_via_api: true,
      renew: true,
      transfer: false,
      set_nameservers: true,
      dns_records: true,
      dns_write_is_full_replace: false,
      email_forwarding: 'free_20_addresses',
      free_forward_addresses: 20, // $3/address/yr beyond that
    },
    async checkAvailability(names) {
      if (!live) return names.map((n) => simulate.availability(n));
      const out = [];
      for (const n of names) {
        const r = await call(`/domain/checkDomain/${encodeURIComponent(n)}`);
        out.push({
          domain: n,
          available: r?.response?.avail === 'yes',
          premium: r?.response?.type === 'PREMIUM',
          price: Number(r?.response?.price ?? 0),
          currency: 'USD',
          price_class: r?.response?.type?.toLowerCase() ?? 'standard',
        });
      }
      return out;
    },
    async register({ domain, years = 1, contacts }) {
      if (!live) return { accepted: true, opId: simulate.opId('register'), mode: 'simulate' };
      const r = await call(`/domain/create/${encodeURIComponent(domain)}`, { years, ...(contacts ?? {}) });
      return { accepted: true, opId: r?.orderId ?? null, mode: 'live' };
    },
    async renew({ domain, years = 1 }) {
      if (!live) return { accepted: true, opId: simulate.opId('renew'), mode: 'simulate' };
      await call(`/domain/renew/${encodeURIComponent(domain)}`, { years });
      return { accepted: true, mode: 'live' };
    },
    async setNameservers({ domain, hosts }) {
      if (!live) return { ok: true, mode: 'simulate', hosts };
      await call(`/domain/updateNs/${encodeURIComponent(domain)}`, { ns: hosts });
      return { ok: true, mode: 'live', hosts };
    },
    async listDnsRecords({ domain }) {
      if (!live) return simulate.dnsRecords(domain);
      const r = await call(`/dns/retrieve/${encodeURIComponent(domain)}`);
      return (r?.records ?? []).map((x) => ({
        name: x.name,
        type: x.type,
        value: x.content,
        ttl: Number(x.ttl),
        priority: x.prio ? Number(x.prio) : undefined,
        purpose: 'custom',
      }));
    },
    // Porkbun writes records individually, so partial writes are safe here.
    async putDnsRecords({ domain, records }) {
      if (!live) return { ok: true, mode: 'simulate', count: records.length };
      for (const r of records) {
        await call(`/dns/create/${encodeURIComponent(domain)}`, {
          name: r.name,
          type: r.type,
          content: r.value,
          ttl: String(r.ttl),
          ...(r.priority != null ? { prio: String(r.priority) } : {}),
        });
      }
      return { ok: true, mode: 'live', count: records.length };
    },
    async setEmailForward({ domain, alias, target }) {
      if (!live) return { ok: true, mode: 'simulate', alias, target };
      await call(`/email/forward/${encodeURIComponent(domain)}`, { alias, target });
      return { ok: true, mode: 'live', alias, target };
    },
  };
}

/**
 * No API access, premium name, or a TLD the registrar API refuses: postage
 * hands the job to a browser-use worker and waits for the confirmation.
 */
function browserHandoff() {
  return {
    id: 'browser',
    live: false,
    capabilities: {
      register_via_api: false,
      browser_handoff: true,
      renew: false,
      set_nameservers: false,
      dns_records: false,
      email_forwarding: 'manual',
    },
    async checkAvailability(names) {
      return names.map((n) => ({ ...simulate.availability(n), requires_browser: true }));
    },
    async register({ domain, years = 1 }) {
      return {
        accepted: false,
        mode: 'browser_handoff',
        handoff: {
          domain,
          years,
          steps: [
            'open registrar checkout for the domain',
            'complete purchase with the saved payment method',
            'confirm the domain appears in the account',
            'return the nameserver pair to postage',
          ],
          return_url: `/v1/domain-api/domains/${domain}/handoff/complete`,
        },
      };
    },
    async setNameservers({ hosts }) { return { ok: false, mode: 'browser_handoff', hosts }; },
    async listDnsRecords({ domain }) { return simulate.dnsRecords(domain); },
    async putDnsRecords() { return { ok: false, mode: 'browser_handoff' }; },
  };
}
