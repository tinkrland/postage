/**
 * DNS API surface (/v1/dns-api). Separate key, separate scopes, separate
 * policy from the Domain API. Every write is authorized against the domain's
 * scope before it reaches a provider.
 */
import { id, now, j, audit } from '../lib/db.js';
import { bad, notFound, created, ok } from '../lib/http.js';
import { authenticate } from '../lib/auth.js';
import { getPolicy, setPolicy, authorize, assertAuthorized } from '../lib/policy.js';
import {
  getDomain, adapterFor, writeRecords, refreshHealth,
} from '../lib/service.js';

const SURFACE = 'dns_api';

const scopeOf = (db, domain) => ({ policy: getPolicy(db, domain.id), domain });

export const dnsRoutes = [
  ['GET', '/v1/dns-api/domains/:id/records', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'dns:read');
    const domain = getDomain(db, auth.tenantId, ctx.params.id);
    const { dns } = adapterFor(db, auth.tenantId, domain);
    const local = db.prepare(`SELECT * FROM dns_records WHERE domain_id = ? ORDER BY name, type`).all(domain.id);
    let remote = null;
    if (ctx.query.live === 'true') {
      remote = await dns.listRecords({ domain: domain.name });
    }
    return {
      domain: domain.name,
      dns_provider: domain.dns_provider,
      mode: dns.live ? 'live' : 'simulate',
      write_mode: dns.write_mode,
      records: local,
      remote: remote ?? undefined,
      policy: getPolicy(db, domain.id),
    };
  }],

  ['POST', '/v1/dns-api/domains/:id/records', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'dns:write');
    const domain = getDomain(db, auth.tenantId, ctx.params.id);
    const input = Array.isArray(ctx.body.records) ? ctx.body.records : [ctx.body];
    if (!input.length) throw bad('Provide a record or records[]');

    const { policy } = scopeOf(db, domain);
    const existingCount = db.prepare(`SELECT COUNT(*) AS n FROM dns_records WHERE domain_id = ?`).get(domain.id).n;

    // authorize the whole batch before writing anything
    const decisions = input.map((r, i) => {
      const record = {
        name: r.name ? String(r.name) : domain.name,
        type: String(r.type || '').toUpperCase(),
        value: r.value ?? r.content,
        ttl: r.ttl ?? 3600,
        purpose: r.purpose ?? 'custom',
      };
      if (!record.type) throw bad(`records[${i}] is missing type`);
      if (record.value == null) throw bad(`records[${i}] is missing value`);
      const existing = db.prepare(
        `SELECT * FROM dns_records WHERE domain_id = ? AND name = ? AND type = ?`
      ).get(domain.id, record.name, record.type);
      const decision = authorize(policy, domain, record, {
        existing, recordCount: existingCount + i,
      });
      if (!decision.allowed) {
        const err = bad(`records[${i}] refused: ${decision.reason}`);
        err.status = 403;
        err.code = decision.code;
        err.detail = { index: i, record, ...(decision.detail || {}) };
        throw err;
      }
      return { record, existing };
    });

    const { dns } = adapterFor(db, auth.tenantId, domain);
    const results = [];
    for (const { record } of decisions) {
      const providerResult = await dns.upsertRecord({ domain: domain.name, record });
      const [written] = writeRecords(db, domain, [{ ...record, source: 'api' }]);
      results.push({ record: written, provider: providerResult });
    }
    const all = db.prepare(`SELECT * FROM dns_records WHERE domain_id = ?`).all(domain.id);
    const health = refreshHealth(db, domain, all);
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'dns.records.create',
      target: domain.name, detail: { count: results.length, records: results.map((r) => `${r.record.type} ${r.record.name}`) },
    });
    return created({ domain: domain.name, written: results, health, dns_mode: dns.live ? 'live' : 'simulate' });
  }],

  ['PATCH', '/v1/dns-api/domains/:id/records/:recordId', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'dns:write');
    const domain = getDomain(db, auth.tenantId, ctx.params.id);
    const existing = db.prepare(`SELECT * FROM dns_records WHERE id = ? AND domain_id = ?`)
      .get(ctx.params.recordId, domain.id);
    if (!existing) throw notFound('No such record');
    const policy = getPolicy(db, domain.id);
    const next = {
      name: ctx.body.name ?? existing.name,
      type: (ctx.body.type ?? existing.type).toUpperCase(),
      value: ctx.body.value ?? existing.value,
      ttl: ctx.body.ttl ?? existing.ttl,
      purpose: existing.purpose,
    };
    assertAuthorized(policy, domain, next, { existing });
    const { dns } = adapterFor(db, auth.tenantId, domain);
    await dns.upsertRecord({ domain: domain.name, record: next });
    db.prepare(`UPDATE dns_records SET name = ?, type = ?, value = ?, ttl = ?, updated_at = ? WHERE id = ?`)
      .run(next.name, next.type, next.value, next.ttl, now(), existing.id);
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'dns.records.update',
      target: `${next.type} ${next.name}`, detail: { before: existing, after: next },
    });
    return { record: db.prepare(`SELECT * FROM dns_records WHERE id = ?`).get(existing.id) };
  }],

  ['DELETE', '/v1/dns-api/domains/:id/records/:recordId', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'dns:write');
    const domain = getDomain(db, auth.tenantId, ctx.params.id);
    const existing = db.prepare(`SELECT * FROM dns_records WHERE id = ? AND domain_id = ?`)
      .get(ctx.params.recordId, domain.id);
    if (!existing) throw notFound('No such record');
    const policy = getPolicy(db, domain.id);
    assertAuthorized(policy, domain, {}, { existing });
    const { dns } = adapterFor(db, auth.tenantId, domain);
    const providerResult = await dns.deleteRecord({ domain: domain.name, record: existing });
    db.prepare(`DELETE FROM dns_records WHERE id = ?`).run(existing.id);
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'dns.records.delete',
      target: `${existing.type} ${existing.name}`, detail: { provider: providerResult },
    });
    return { deleted: existing.id, provider: providerResult };
  }],

  ['GET', '/v1/dns-api/domains/:id/access', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'dns:read');
    const domain = getDomain(db, auth.tenantId, ctx.params.id);
    return { domain: domain.name, dns_control: !!domain.dns_control, policy: getPolicy(db, domain.id) };
  }],

  ['PUT', '/v1/dns-api/domains/:id/access', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'dns:policy');
    const domain = getDomain(db, auth.tenantId, ctx.params.id);
    const patch = {};
    for (const k of ['allowed_types', 'allowed_names', 'allow_apex', 'min_ttl', 'max_ttl', 'max_records', 'require_confirmation']) {
      if (ctx.body[k] !== undefined) patch[k] = ctx.body[k];
    }
    if (patch.allowed_types) {
      const valid = ['A', 'AAAA', 'CNAME', 'TXT', 'MX', 'SRV', 'CAA'];
      const badTypes = patch.allowed_types.filter((t) => !valid.includes(String(t).toUpperCase()));
      if (badTypes.length) throw bad(`Unsupported record types: ${badTypes.join(', ')}`);
      patch.allowed_types = patch.allowed_types.map((t) => String(t).toUpperCase());
    }
    if (ctx.body.dns_control !== undefined) {
      db.prepare(`UPDATE domains SET dns_control = ?, updated_at = ? WHERE id = ?`)
        .run(ctx.body.dns_control ? 1 : 0, now(), domain.id);
    }
    const policy = setPolicy(db, domain.id, patch);
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'dns.policy.update',
      target: domain.name, detail: { patch, dns_control: ctx.body.dns_control },
    });
    const fresh = db.prepare(`SELECT * FROM domains WHERE id = ?`).get(domain.id);
    return {
      domain: domain.name,
      dns_control: !!fresh.dns_control,
      policy,
      note: 'Scoped keys can only touch the names and types listed here. Apex and provisioning records stay locked.',
    };
  }],

  ['POST', '/v1/dns-api/domains/:id/access/check', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'dns:read');
    const domain = getDomain(db, auth.tenantId, ctx.params.id);
    const policy = getPolicy(db, domain.id);
    const record = {
      name: ctx.body.name ?? domain.name,
      type: String(ctx.body.type || 'TXT').toUpperCase(),
      ttl: ctx.body.ttl ?? 3600,
      purpose: ctx.body.purpose ?? 'custom',
    };
    const existingCount = db.prepare(`SELECT COUNT(*) AS n FROM dns_records WHERE domain_id = ?`).get(domain.id).n;
    const decision = authorize(policy, domain, record, { recordCount: existingCount });
    return ok({
      allowed: decision.allowed,
      code: decision.code,
      reason: decision.reason ?? 'within scope',
      normalized: decision.normalized ?? null,
      policy,
      dry_run: true,
    });
  }],

  ['POST', '/v1/dns-api/domains/:id/verify', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'dns:read');
    const domain = getDomain(db, auth.tenantId, ctx.params.id);
    const { dns } = adapterFor(db, auth.tenantId, domain);
    const report = await dns.verify({ domain: domain.name });
    const all = db.prepare(`SELECT * FROM dns_records WHERE domain_id = ?`).all(domain.id);
    refreshHealth(db, domain, all);
    return ok({ domain: domain.name, verification: report, mode: dns.live ? 'live' : 'simulate' });
  }],

  ['POST', '/v1/dns-api/domains/:id/sync', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'dns:write');
    const domain = getDomain(db, auth.tenantId, ctx.params.id);
    const { dns } = adapterFor(db, auth.tenantId, domain);
    const remote = await dns.listRecords({ domain: domain.name });
    const known = db.prepare(`SELECT * FROM dns_records WHERE domain_id = ?`).all(domain.id);
    const drift = [];
    for (const r of remote) {
      const match = known.find((k) => k.name === r.name && k.type === r.type);
      if (!match) drift.push({ change: 'added_upstream', record: r });
      else if (String(match.value) !== String(r.value)) drift.push({ change: 'value_changed', record: r, was: match.value });
    }
    for (const k of known) {
      if (!remote.find((r) => r.name === k.name && r.type === k.type)) {
        drift.push({ change: 'missing_upstream', record: k });
      }
    }
    audit(db, { tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'dns.sync', target: domain.name, detail: { drift: drift.length } });
    return ok({ domain: domain.name, upstream_records: remote.length, local_records: known.length, drift, mode: dns.live ? 'live' : 'simulate' });
  }],
];
