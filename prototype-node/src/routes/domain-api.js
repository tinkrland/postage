/**
 * Domain API surface (/v1/domain-api).
 * Buying, renewing, attaching and handing off domains. It never writes DNS.
 */
import { id, now, j, audit } from '../lib/db.js';
import { bad, notFound, created, accepted, conflict, ok } from '../lib/http.js';
import { authenticate } from '../lib/auth.js';
import { registrarFor } from '../adapters/registrars.js';
import {
  getDomain, serializeDomain, registrarCreds, adapterFor, asyncOp, setAsyncOp,
  validDomain, ensureDefaultPolicy,
} from '../lib/service.js';
import { recipeFor } from '../recipes.js';

const SURFACE = 'domain_api';

export const domainRoutes = [
  ['POST', '/v1/domain-api/search', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'domains:read');
    const names = (ctx.body.names || []).map((n) => String(n).toLowerCase().trim()).filter(Boolean);
    if (!names.length) throw bad('Provide names[] to check');
    for (const n of names) if (!validDomain(n)) throw bad(`"${n}" is not a valid domain`);
    const creds = registrarCreds(db, auth.tenantId, ctx.body.registrar || 'spaceship');
    const adapter = registrarFor(ctx.body.registrar || 'spaceship', creds);
    const results = await adapter.checkAvailability(names.slice(0, 50));
    return ok({
      registrar: adapter.id,
      mode: adapter.live ? 'live' : 'simulate',
      results: results.map((r) => ({ ...r, renewal_note: 'renewal price applies from year two' })),
    });
  }],

  ['POST', '/v1/domain-api/domains', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'domains:register');
    const name = String(ctx.body.name || '').toLowerCase().trim();
    if (!validDomain(name)) throw bad('name must be a registrable domain');
    const existing = db.prepare(`SELECT id FROM domains WHERE tenant_id = ? AND name = ?`).get(auth.tenantId, name);
    if (existing) throw conflict(`${name} is already attached`, { domain_id: existing.id });

    const registrarKind = ctx.body.registrar || 'spaceship';
    const action = ctx.body.action || 'register'; // register | attach
    const mode = ctx.body.mode || 'managed';
    const sub = ctx.body.agent_subdomain || 'agents';
    const adapter = registrarFor(registrarKind, registrarCreds(db, auth.tenantId, registrarKind));

    const did = id('dom');
    const status = action === 'attach' ? 'active' : 'pending';
    db.prepare(
      `INSERT INTO domains (id, tenant_id, name, status, mode, registrar, dns_provider, agent_subdomain,
         auto_renew, privacy_level, registered_at, expires_at, dns_control, created_at, updated_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
    ).run(did, auth.tenantId, name, status, mode, registrarKind,
      ctx.body.dns_provider || registrarKind, sub, ctx.body.auto_renew ? 1 : 0,
      ctx.body.privacy || 'high', action === 'attach' ? now() : null, null, 0, now(), now());
    ensureDefaultPolicy(db, did);

    let registration = null;
    let opId = null;
    if (action === 'register') {
      registration = await adapter.register({
        domain: name,
        years: ctx.body.years || 1,
        autoRenew: !!ctx.body.auto_renew,
        privacy: ctx.body.privacy || 'high',
        contacts: ctx.body.contacts,
      });
      if (registration.mode === 'browser_handoff') {
        db.prepare(`UPDATE domains SET status = 'awaiting_handoff', updated_at = ? WHERE id = ?`).run(now(), did);
      } else {
        opId = asyncOp(db, auth.tenantId, 'domain_register', { domain: name, upstream_op: registration.opId });
        if (registration.mode === 'simulate') {
          db.prepare(`UPDATE domains SET status = 'registered', registered_at = ?, expires_at = ?, updated_at = ? WHERE id = ?`)
            .run(now(), new Date(Date.now() + 365 * 864e5).toISOString(), now(), did);
          setAsyncOp(db, opId, 'success', { domain: name, simulated: true });
        }
      }
    }

    const row = db.prepare(`SELECT * FROM domains WHERE id = ?`).get(did);
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: `domain.${action}`,
      target: name, detail: { registrar: registrarKind, mode },
    });
    const body = {
      domain: serializeDomain(db, row),
      registration,
      operation_id: opId,
      next: action === 'register'
        ? ['poll GET /v1/domain-api/ops/{id}', 'then POST /v1/domain-api/domains/{id}/provisioning/{recipe}']
        : ['POST /v1/dns-api/domains/{id}/records to publish the record set'],
    };
    return created(body);
  }],

  ['GET', '/v1/domain-api/domains', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'domains:read');
    const rows = db.prepare(`SELECT * FROM domains WHERE tenant_id = ? ORDER BY created_at DESC`).all(auth.tenantId);
    return { domains: rows.map((r) => serializeDomain(db, r)), count: rows.length };
  }],

  ['GET', '/v1/domain-api/domains/:id', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'domains:read');
    const row = getDomain(db, auth.tenantId, ctx.params.id);
    const ops = db.prepare(
      `SELECT id, kind, status, detail_json, created_at FROM async_ops WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 5`
    ).all(auth.tenantId);
    return { domain: serializeDomain(db, row), recent_operations: ops.map((o) => ({ ...o, detail: j(o.detail_json, {}) })) };
  }],

  ['POST', '/v1/domain-api/domains/:id/renew', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'domains:write');
    const row = getDomain(db, auth.tenantId, ctx.params.id);
    const adapter = registrarFor(row.registrar, registrarCreds(db, auth.tenantId, row.registrar));
    const res = await adapter.renew({ domain: row.name, years: ctx.body.years || 1 });
    const opId = asyncOp(db, auth.tenantId, 'domain_renew', { domain: row.name, upstream_op: res.opId });
    if (res.mode === 'simulate') setAsyncOp(db, opId, 'success', { simulated: true });
    audit(db, { tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'domain.renew', target: row.name });
    return accepted({ renewal: res, operation_id: opId });
  }],

  ['POST', '/v1/domain-api/domains/:id/nameservers', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'domains:write');
    const row = getDomain(db, auth.tenantId, ctx.params.id);
    const hosts = ctx.body.hosts || [];
    if (!Array.isArray(hosts) || hosts.length < 2) throw bad('Provide at least two nameserver hosts');
    const adapter = registrarFor(row.registrar, registrarCreds(db, auth.tenantId, row.registrar));
    const res = await adapter.setNameservers({ domain: row.name, hosts });
    db.prepare(`UPDATE domains SET nameservers_json = ?, updated_at = ? WHERE id = ?`)
      .run(JSON.stringify(hosts), now(), row.id);
    audit(db, { tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'domain.nameservers', target: row.name, detail: { hosts } });
    return { domain: row.name, nameservers: hosts, provider_result: res };
  }],

  ['POST', '/v1/domain-api/domains/:id/handoff', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'domains:write');
    const row = getDomain(db, auth.tenantId, ctx.params.id);
    const adapter = registrarFor('browser');
    const handoff = await adapter.register({ domain: row.name, years: ctx.body.years || 1 });
    db.prepare(`UPDATE domains SET status = 'awaiting_handoff', updated_at = ? WHERE id = ?`).run(now(), row.id);
    return ok({
      reason: 'Registrar API cannot complete this purchase (premium name, unsupported TLD, or no API key).',
      handoff: handoff.handoff,
      browser_task: {
        url: `https://www.spaceship.com/domain-search/?query=${encodeURIComponent(row.name)}`,
        steps: handoff.handoff.steps,
        resume_with: `POST /v1/domain-api/domains/${row.id}/handoff/complete`,
      },
    });
  }],

  ['POST', '/v1/domain-api/domains/:id/handoff/complete', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'domains:write');
    const row = getDomain(db, auth.tenantId, ctx.params.id);
    const nameservers = ctx.body.nameservers || [];
    db.prepare(`UPDATE domains SET status = 'registered', registered_at = ?, expires_at = ?, nameservers_json = ?, updated_at = ? WHERE id = ?`)
      .run(now(), new Date(Date.now() + 365 * 864e5).toISOString(), JSON.stringify(nameservers), now(), row.id);
    audit(db, { tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'domain.handoff_complete', target: row.name });
    const fresh = db.prepare(`SELECT * FROM domains WHERE id = ?`).get(row.id);
    return { domain: serializeDomain(db, fresh), next: ['choose a provisioning recipe'] };
  }],

  ['GET', '/v1/domain-api/domains/:id/provisioning/:recipe', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'domains:read');
    const row = getDomain(db, auth.tenantId, ctx.params.id);
    const recipe = recipeFor(ctx.params.recipe);
    return { domain: row.name, ...recipe.plan(db, row, ctx.query) };
  }],

  ['POST', '/v1/domain-api/domains/:id/provisioning/:recipe', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'domains:write');
    const row = getDomain(db, auth.tenantId, ctx.params.id);
    const recipe = recipeFor(ctx.params.recipe);
    const result = recipe.apply(db, auth.tenantId, row, ctx.body || {});
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE,
      action: `provisioning.${recipe.id}`, target: row.name, detail: { recipe: recipe.id },
    });
    const fresh = db.prepare(`SELECT * FROM domains WHERE id = ?`).get(row.id);
    return { ...result, domain: serializeDomain(db, fresh) };
  }],

  ['GET', '/v1/domain-api/ops/:opId', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'domains:read');
    const op = db.prepare(`SELECT * FROM async_ops WHERE id = ? AND tenant_id = ?`).get(ctx.params.opId, auth.tenantId);
    if (!op) throw notFound('No such operation');
    return { operation: { ...op, detail: j(op.detail_json, {}) } };
  }],
];
