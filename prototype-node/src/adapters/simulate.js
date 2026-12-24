/**
 * Deterministic stand-ins so the whole product is runnable and testable with no
 * credentials. Every adapter falls back to this when it has no live secret.
 */
export const simulate = {
  availability(name) {
    const h = hash(name);
    const tld = name.split('.').slice(1).join('.');
    const premium = h % 17 === 0;
    const available = h % 5 !== 0;
    const base = { com: 9.98, io: 32.98, dev: 12.98, app: 14.98, email: 24.98, ai: 79.98, co: 24.98 }[tld] ?? 11.98;
    return {
      domain: name,
      available,
      premium,
      price: Number((premium ? base * 12 : base).toFixed(2)),
      renewal_price: Number((base * (premium ? 12 : 1.05)).toFixed(2)),
      currency: 'USD',
      price_class: premium ? 'premium' : 'standard',
      simulated: true,
    };
  },
  dnsRecords(domain) {
    return [
      { name: domain, type: 'MX', value: '10 inbound.postage.email', ttl: 3600, purpose: 'mx' },
      { name: domain, type: 'TXT', value: 'v=spf1 include:postage.email ~all', ttl: 3600, purpose: 'spf' },
      { name: `postage._domainkey.${domain}`, type: 'TXT', value: 'v=DKIM1; k=rsa; p=SIMULATED', ttl: 3600, purpose: 'dkim' },
      { name: `_dmarc.${domain}`, type: 'TXT', value: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@postage.email', ttl: 3600, purpose: 'dmarc' },
    ];
  },
  opId(kind) {
    return `${kind}_sim_${Math.random().toString(36).slice(2, 10)}`;
  },
};

export function hash(s) {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

export async function fetchJson(url, { method = 'GET', headers = {}, body, timeoutMs = 15000 } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method,
      headers: { accept: 'application/json', 'content-type': 'application/json', ...headers },
      body: body ? JSON.stringify(body) : undefined,
      signal: ctrl.signal,
    });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
    if (!res.ok) {
      const err = new Error(`Upstream ${res.status} ${url}`);
      err.status = res.status;
      err.upstream = json;
      throw err;
    }
    return { status: res.status, headers: res.headers, json };
  } finally {
    clearTimeout(timer);
  }
}
