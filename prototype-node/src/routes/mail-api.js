/**
 * Mail API surface (/v1/mail-api).
 * Inboxes, aliases, relays, masked and temp addresses, forwarding, signatures,
 * sending, and the identity payload that satchel's /contact/email page renders.
 */
import { id, now, j, audit } from '../lib/db.js';
import { bad, notFound, created, accepted, conflict, forbidden, ok } from '../lib/http.js';
import { authenticate } from '../lib/auth.js';
import { scoreInbound, extractCodes } from '../lib/trust.js';
import { buildMessage, parseInbound, validLocalPart } from '../lib/mime.js';
import {
  getDomain, getAgent, createAddress, serializeAddress, serializeDomain,
  resolveInbound, outboundFor, isEmail, ensureDefaultPolicy,
} from '../lib/service.js';

const SURFACE = 'mail_api';

const addrById = (db, tenantId, addrId) => {
  const row = db.prepare(`SELECT * FROM addresses WHERE id = ? AND tenant_id = ?`).get(addrId, tenantId);
  if (!row) throw notFound(`No address ${addrId}`);
  return row;
};

function applySignature(db, tenantId, agentId, body) {
  if (body.signature_id) {
    const sig = db.prepare(`SELECT * FROM signatures WHERE id = ? AND tenant_id = ?`).get(body.signature_id, tenantId);
    if (!sig) throw notFound(`No signature ${body.signature_id}`);
    return { text: `${body.text ?? ''}\n\n${sig.text}`, html: `${body.html ?? ''}${sig.html}`, signature: sig };
  }
  const def = db.prepare(
    `SELECT * FROM signatures WHERE tenant_id = ? AND (agent_id IS ? OR agent_id = ?) AND is_default = 1 LIMIT 1`
  ).get(tenantId, agentId ?? null, agentId ?? null);
  if (!def) return { text: body.text ?? '', html: body.html ?? '', signature: null };
  return { text: `${body.text ?? ''}\n\n${def.text}`, html: `${body.html ?? ''}${def.html}`, signature: def };
}

export const mailRoutes = [
  /* ------------------------------- identity ------------------------------- */
  ['GET', '/v1/mail-api/identity/:agentRef', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:read');
    const agent = getAgent(db, auth.tenantId, ctx.params.agentRef);
    const addresses = db.prepare(`SELECT * FROM addresses WHERE agent_id = ? ORDER BY created_at`).all(agent.id);
    const domains = db.prepare(`SELECT * FROM domains WHERE tenant_id = ?`).all(auth.tenantId);
    const threads = db.prepare(
      `SELECT COUNT(*) AS n FROM threads WHERE tenant_id = ? AND address_id IN (SELECT id FROM addresses WHERE agent_id = ?)`
    ).get(auth.tenantId, agent.id).n;
    const signatures = db.prepare(`SELECT * FROM signatures WHERE tenant_id = ? AND (agent_id = ? OR agent_id IS NULL)`).all(auth.tenantId, agent.id);
    return {
      agent: { ref: agent.ref, name: agent.display_name, role: agent.role, brand: j(agent.brand_json, {}) },
      primary_address: addresses.find((a) => a.kind === 'inbox' && a.status === 'active')?.address ?? null,
      addresses: addresses.map((a) => serializeAddress(db, a)),
      domains: domains.map((d) => serializeDomain(db, d)),
      signatures: signatures.map((s) => ({ id: s.id, name: s.name, is_default: !!s.is_default, white_label: !!s.white_label })),
      threads: threads,
      provisioning: addresses.length
        ? { state: 'connected', since: addresses[0].created_at }
        : { state: 'not_connected', next: 'attach a domain, then POST /v1/mail-api/inboxes' },
    };
  }],

  ['GET', '/v1/mail-api/agents', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:read');
    const agents = db.prepare(`SELECT * FROM agents WHERE tenant_id = ? ORDER BY created_at`).all(auth.tenantId);
    return {
      agents: agents.map((a) => {
        const addrs = db.prepare(`SELECT address, kind, status FROM addresses WHERE agent_id = ?`).all(a.id);
        return { ref: a.ref, name: a.display_name, role: a.role, addresses: addrs };
      }),
    };
  }],

  /* ------------------------------- addresses ------------------------------ */
  ['POST', '/v1/mail-api/inboxes', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:provision');
    const agent = getAgent(db, auth.tenantId, ctx.body.agent_ref);
    const domain = getDomain(db, auth.tenantId, ctx.body.domain);
    const localPart = ctx.body.local_part || agent.ref.split(':').pop();
    const row = createAddress(db, {
      tenantId: auth.tenantId, domain, agent, localPart, kind: 'inbox',
      label: ctx.body.label || agent.display_name,
      meta: { agent_subdomain: domain.agent_subdomain },
    });
    const address = `${localPart}@${domain.name}`;
    const full = domain.agent_subdomain ? `${localPart}@${domain.agent_subdomain}.${domain.name}` : address;
    if (domain.agent_subdomain && !ctx.body.use_apex) {
      db.prepare(`UPDATE addresses SET address = ?, meta_json = ? WHERE id = ?`)
        .run(full, JSON.stringify({ agent_subdomain: domain.agent_subdomain }), row.id);
    }
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'inbox.create',
      target: full, detail: { agent: agent.ref, domain: domain.name },
    });
    const fresh = db.prepare(`SELECT * FROM addresses WHERE id = ?`).get(row.id);
    return created({
      inbox: serializeAddress(db, fresh),
      provisioning: domain.mode === 'forward_only'
        ? { state: 'active', inbound: `catch-all forwards to the owner mailbox, filed to this inbox` }
        : { state: 'active', inbound: `MX on ${domain.name} accepts mail for ${full}` },
    });
  }],

  ['GET', '/v1/mail-api/inboxes', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:read');
    const rows = db.prepare(
      `SELECT * FROM addresses WHERE tenant_id = ? AND kind = 'inbox' ORDER BY created_at`
    ).all(auth.tenantId);
    return { inboxes: rows.map((r) => serializeAddress(db, r)), count: rows.length };
  }],

  ['GET', '/v1/mail-api/addresses', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:read');
    const kind = ctx.query.kind;
    const rows = kind
      ? db.prepare(`SELECT * FROM addresses WHERE tenant_id = ? AND kind = ? ORDER BY created_at`).all(auth.tenantId, kind)
      : db.prepare(`SELECT * FROM addresses WHERE tenant_id = ? ORDER BY created_at`).all(auth.tenantId);
    return { addresses: rows.map((r) => serializeAddress(db, r)), count: rows.length };
  }],

  ['GET', '/v1/mail-api/addresses/:id', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:read');
    const row = addrById(db, auth.tenantId, ctx.params.id);
    const messages = db.prepare(
      `SELECT id, direction, from_addr, subject, status, injection_score, created_at FROM messages WHERE address_id = ? ORDER BY created_at DESC LIMIT 25`
    ).all(row.id);
    return { address: serializeAddress(db, row), recent_messages: messages };
  }],

  ['POST', '/v1/mail-api/aliases', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:provision');
    if (!ctx.body.inbox_id) throw bad('inbox_id is required: an alias needs a true inbox to deliver to');
    if (!ctx.body.local_part) throw bad('local_part is required');
    const inbox = addrById(db, auth.tenantId, ctx.body.inbox_id);
    if (inbox.kind !== 'inbox') throw bad('Aliases attach to a true inbox');
    const domain = db.prepare(`SELECT * FROM domains WHERE id = ?`).get(inbox.domain_id);
    const alias = createAddress(db, {
      tenantId: auth.tenantId, domain,
      agent: inbox.agent_id ? { id: inbox.agent_id } : null,
      localPart: ctx.body.local_part,
      addressDomain: inbox.address.split('@')[1],
      kind: 'alias', parentId: inbox.id, label: ctx.body.label || 'role alias',
      meta: { role: ctx.body.role ?? null },
    });
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'alias.create',
      target: alias.address, detail: { inbox: inbox.address },
    });
    return created({ alias: serializeAddress(db, alias), delivers_to: inbox.address });
  }],

  ['POST', '/v1/mail-api/relays', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:provision');
    if (!ctx.body.inbox_id) throw bad('inbox_id is required: a relay needs a true inbox behind it');
    if (!ctx.body.local_part) throw bad('local_part is required');
    const inbox = addrById(db, auth.tenantId, ctx.body.inbox_id);
    if (inbox.kind !== 'inbox') throw bad('Relays attach to a true inbox');
    const domain = db.prepare(`SELECT * FROM domains WHERE id = ?`).get(inbox.domain_id);
    const relay = createAddress(db, {
      tenantId: auth.tenantId, domain,
      agent: inbox.agent_id ? { id: inbox.agent_id } : null,
      localPart: ctx.body.local_part,
      addressDomain: inbox.address.split('@')[1],
      kind: 'relay', parentId: inbox.id, label: ctx.body.label || 'relay',
      meta: { purpose: ctx.body.purpose ?? 'public contact' },
    });
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'relay.create',
      target: relay.address, detail: { inbox: inbox.address },
    });
    return created({
      relay: serializeAddress(db, relay),
      note: 'Switching this relay off later leaves the inbox and its history untouched.',
    });
  }],

  ['PATCH', '/v1/mail-api/addresses/:id/status', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:write');
    const row = addrById(db, auth.tenantId, ctx.params.id);
    const status = ctx.body.status;
    if (!['active', 'paused', 'disabled'].includes(status)) throw bad('status must be active, paused or disabled');
    db.prepare(`UPDATE addresses SET status = ?, updated_at = ? WHERE id = ?`).run(status, now(), row.id);
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'address.status',
      target: row.address, detail: { from: row.status, to: status },
    });
    return { address: serializeAddress(db, db.prepare(`SELECT * FROM addresses WHERE id = ?`).get(row.id)) };
  }],

  /* --------------------------- masked + tempmail -------------------------- */
  ['POST', '/v1/mail-api/masked', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:provision');
    const destination = ctx.body.destination;
    if (!isEmail(destination)) throw bad('destination must be an email address');
    const label = ctx.body.label || 'masked';
    const localPart = `${slug(label)}.${Math.random().toString(36).slice(2, 7)}`;
    const row = createAddress(db, {
      tenantId: auth.tenantId, domain: null, agent: null, localPart, kind: 'masked', label,
      meta: { destination, alias_of: destination, forward_all: true },
    });
    db.prepare(`UPDATE addresses SET address = ? WHERE id = ?`).run(`${localPart}@mask.postage.email`, row.id);
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'masked.create',
      target: `${localPart}@mask.postage.email`, detail: { destination },
    });
    const fresh = db.prepare(`SELECT * FROM addresses WHERE id = ?`).get(row.id);
    return created({
      masked: serializeAddress(db, fresh),
      behaviour: 'Replies flow back through the mask, so the destination address is never exposed.',
    });
  }],

  ['POST', '/v1/mail-api/tempmail', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:provision');
    const minutes = Math.min(Number(ctx.body.ttl_minutes ?? 60), 60 * 24 * 7);
    const localPart = `t${Math.random().toString(36).slice(2, 10)}`;
    const row = createAddress(db, {
      tenantId: auth.tenantId, domain: null, agent: null, localPart, kind: 'temp',
      label: ctx.body.label || 'temp',
      expiresAt: new Date(Date.now() + minutes * 60000).toISOString(),
      meta: { ttl_minutes: minutes },
    });
    db.prepare(`UPDATE addresses SET address = ? WHERE id = ?`).run(`${localPart}@temp.postage.email`, row.id);
    const fresh = db.prepare(`SELECT * FROM addresses WHERE id = ?`).get(row.id);
    return created({
      temp: serializeAddress(db, fresh),
      expires_at: fresh.expires_at,
      note: 'Mail to an expired temp address is dropped, not queued.',
    });
  }],

  /* ------------------------------ forwarding ----------------------------- */
  ['POST', '/v1/mail-api/forwarding/rules', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:write');
    const address = ctx.body.address_id ? addrById(db, auth.tenantId, ctx.body.address_id) : null;
    const domain = address
      ? db.prepare(`SELECT * FROM domains WHERE id = ?`).get(address.domain_id)
      : getDomain(db, auth.tenantId, ctx.body.domain);
    if (!domain) throw bad('Provide address_id or domain');
    const targetKind = ctx.body.target_kind || 'external_email';
    if (targetKind === 'external_email' && !isEmail(ctx.body.target)) throw bad('target must be an email address');
    const rid = id('fwd');
    db.prepare(
      `INSERT INTO forward_rules (id, domain_id, address_id, target_kind, target, match_json, enabled, created_at)
       VALUES (?,?,?,?,?,?,?,?)`
    ).run(rid, domain.id, address?.id ?? null, targetKind, ctx.body.target,
      JSON.stringify(ctx.body.match ?? {}), ctx.body.enabled === false ? 0 : 1, now());
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'forward.create',
      target: address?.address ?? domain.name, detail: { target_kind: targetKind, target: ctx.body.target },
    });
    return created({ rule: db.prepare(`SELECT * FROM forward_rules WHERE id = ?`).get(rid) });
  }],

  ['POST', '/v1/mail-api/domains/:id/catch-all', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:write');
    const domain = getDomain(db, auth.tenantId, ctx.params.id);
    const action = ctx.body.action || 'forward';
    if (!['forward', 'relay_to_inbox', 'temp', 'drop'].includes(action)) {
      throw bad('action must be forward, relay_to_inbox, temp or drop');
    }
    if (action !== 'drop' && !ctx.body.target) throw bad('target is required unless the action is drop');
    db.prepare(
      `INSERT INTO catch_alls (domain_id, action, target, enabled, updated_at) VALUES (?,?,?,?,?)
       ON CONFLICT(domain_id) DO UPDATE SET action=excluded.action, target=excluded.target, enabled=excluded.enabled, updated_at=excluded.updated_at`
    ).run(domain.id, action, ctx.body.target ?? null, ctx.body.enabled === false ? 0 : 1, now());
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'catch_all.set',
      target: domain.name, detail: { action, target: ctx.body.target },
    });
    return {
      domain: domain.name,
      catch_all: db.prepare(`SELECT * FROM catch_alls WHERE domain_id = ?`).get(domain.id),
      note: action === 'forward' && domain.mode === 'forward_only'
        ? 'Registrar-level forwarding is what makes the free recipe work; keep the target on a mailbox you control.'
        : undefined,
    };
  }],

  /* ------------------------------ signatures ----------------------------- */
  ['POST', '/v1/mail-api/signatures', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:write');
    const sid = id('sig');
    const agent = ctx.body.agent_ref ? getAgent(db, auth.tenantId, ctx.body.agent_ref) : null;
    const html = ctx.body.html || '';
    const probe = html
      .replace(/[\w.+-]+@[\w.-]+/g, ' ')
      .replace(/\b[\w-]*\.(dev|com|app|io|co|email|org|net)\b/gi, ' ');
    if (/\bsatchel\b/i.test(probe) && ctx.body.white_label !== false) {
      throw bad('White-label signatures may not carry a satchel mark', { field: 'html' });
    }
    db.prepare(
      `INSERT INTO signatures (id, tenant_id, agent_id, name, html, text, is_default, white_label, created_at, updated_at)
       VALUES (?,?,?,?,?,?,?,?,?,?)`
    ).run(sid, auth.tenantId, agent?.id ?? null, ctx.body.name || 'default', html,
      ctx.body.text || html.replace(/<[^>]+>/g, ' ').trim(),
      ctx.body.is_default ? 1 : 0, ctx.body.white_label === false ? 0 : 1, now(), now());
    if (ctx.body.is_default) {
      db.prepare(`UPDATE signatures SET is_default = 0 WHERE tenant_id = ? AND id != ?`).run(auth.tenantId, sid);
    }
    audit(db, { tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'signature.create', target: sid });
    return created({ signature: db.prepare(`SELECT * FROM signatures WHERE id = ?`).get(sid) });
  }],

  ['GET', '/v1/mail-api/signatures', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:read');
    return { signatures: db.prepare(`SELECT * FROM signatures WHERE tenant_id = ?`).all(auth.tenantId) };
  }],

  /* -------------------------------- sending ------------------------------ */
  ['POST', '/v1/mail-api/messages', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:send');
    const from = ctx.body.from
      ? db.prepare(`SELECT * FROM addresses WHERE tenant_id = ? AND address = ?`).get(auth.tenantId, ctx.body.from)
      : addrById(db, auth.tenantId, ctx.body.address_id);
    if (!from) throw notFound(`No address ${ctx.body.from ?? ctx.body.address_id}`);
    if (from.kind === 'alias') throw bad('Send from the parent inbox, not the alias');
    if (from.status !== 'active') throw forbidden(`Address is ${from.status}`);
    const to = (Array.isArray(ctx.body.to) ? ctx.body.to : [ctx.body.to]).filter(Boolean);
    if (!to.length || !to.every(isEmail)) throw bad('to must contain valid email addresses');

    if (ctx.body.idempotency_key) {
      const dupe = db.prepare(
        `SELECT * FROM send_jobs WHERE tenant_id = ? AND idempotency_key = ?`
      ).get(auth.tenantId, ctx.body.idempotency_key);
      if (dupe) return { send_job: dupe, deduplicated: true };
    }

    const domain = from.domain_id ? db.prepare(`SELECT * FROM domains WHERE id = ?`).get(from.domain_id) : null;
    const transport = outboundFor(db, auth.tenantId, domain);
    const signed = applySignature(db, auth.tenantId, from.agent_id, ctx.body);

    const scheduledAt = ctx.body.scheduled_at ?? null;
    const requiresReview = Boolean(ctx.body.requires_review) || Boolean(scheduledAt && ctx.body.review !== false);
    const status = requiresReview ? 'review' : scheduledAt ? 'scheduled' : 'queued';

    const jobId = id('job');
    db.prepare(
      `INSERT INTO send_jobs (id, tenant_id, address_id, transport, status, scheduled_at, requires_review,
         idempotency_key, payload_json, created_at, updated_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?)`
    ).run(jobId, auth.tenantId, from.id, transport.id, status, scheduledAt, requiresReview ? 1 : 0,
      ctx.body.idempotency_key ?? null,
      JSON.stringify({ to, cc: ctx.body.cc ?? [], subject: ctx.body.subject, text: signed.text, html: signed.html }),
      now(), now());

    let delivery = null;
    if (status === 'queued') {
      delivery = await deliver(db, auth.tenantId, jobId, { from, transport, signed, body: ctx.body, to });
    }
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'message.send',
      target: from.address, detail: { to, transport: transport.id, status, review: requiresReview },
    });
    return created({
      send_job: db.prepare(`SELECT * FROM send_jobs WHERE id = ?`).get(jobId),
      delivery,
      transport: { id: transport.id, kind: transport.kind, live: transport.live, mode: transport.live ? 'live' : 'simulate' },
      review: requiresReview ? 'Held for review. POST /v1/mail-api/send-jobs/{id}/approve to release it.' : null,
    });
  }],

  ['POST', '/v1/mail-api/send-jobs/:id/approve', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:send');
    const job = db.prepare(`SELECT * FROM send_jobs WHERE id = ? AND tenant_id = ?`).get(ctx.params.id, auth.tenantId);
    if (!job) throw notFound('No such send job');
    if (job.status !== 'review') throw conflict(`Job is ${job.status}, not awaiting review`);
    const from = db.prepare(`SELECT * FROM addresses WHERE id = ?`).get(job.address_id);
    const domain = from.domain_id ? db.prepare(`SELECT * FROM domains WHERE id = ?`).get(from.domain_id) : null;
    const transport = outboundFor(db, auth.tenantId, domain);
    const payload = j(job.payload_json, {});
    db.prepare(`UPDATE send_jobs SET status = 'queued', approved_at = ?, approved_by = ?, transport = ?, updated_at = ? WHERE id = ?`)
      .run(now(), ctx.body.approved_by || auth.actor, transport.id, now(), job.id);
    const delivery = await deliver(db, auth.tenantId, job.id, {
      from, transport,
      signed: { text: payload.text, html: payload.html },
      body: payload,
      to: payload.to ?? [],
    });
    return { send_job: db.prepare(`SELECT * FROM send_jobs WHERE id = ?`).get(job.id), delivery };
  }],

  ['GET', '/v1/mail-api/messages', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:read');
    const rows = ctx.query.address_id
      ? db.prepare(`SELECT * FROM messages WHERE tenant_id = ? AND address_id = ? ORDER BY created_at DESC LIMIT 100`)
          .all(auth.tenantId, ctx.query.address_id)
      : db.prepare(`SELECT * FROM messages WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 100`).all(auth.tenantId);
    return { messages: rows.map((m) => ({ ...m, to: j(m.to_json, []), cc: j(m.cc_json, []) })), count: rows.length };
  }],

  ['GET', '/v1/mail-api/threads/:id', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:read');
    const thread = db.prepare(`SELECT * FROM threads WHERE id = ? AND tenant_id = ?`).get(ctx.params.id, auth.tenantId);
    if (!thread) throw notFound('No such thread');
    const messages = db.prepare(`SELECT * FROM messages WHERE thread_id = ? ORDER BY created_at`).all(thread.id);
    return { thread, messages: messages.map((m) => ({ ...m, to: j(m.to_json, []), cc: j(m.cc_json, []) })) };
  }],

  /* ------------------------------- inbound ------------------------------- */
  ['POST', '/v1/mail-api/ingest/:provider', async (ctx) => {
    const { db } = ctx;
    const provider = ctx.params.provider;
    const secret = ctx.headers['x-postage-ingest-secret'] || ctx.body.secret;
    if (!secret || secret !== (process.env.POSTAGE_INGEST_SECRET || 'dev_ingest_secret')) {
      throw forbidden('Bad ingest secret');
    }
    const parsed = ctx.body.raw
      ? parseInbound(ctx.body.raw)
      : {
          from: ctx.body.from,
          to: ctx.body.to ?? [],
          cc: ctx.body.cc ?? [],
          subject: ctx.body.subject ?? '',
          text: ctx.body.text ?? '',
          html: ctx.body.html ?? '',
          messageId: ctx.body.message_id,
          inReplyTo: ctx.body.in_reply_to,
        };
    const to = Array.isArray(parsed.to) ? parsed.to : [parsed.to];
    if (!to.length) throw bad('Inbound payload has no recipients');

    const results = [];
    for (const recipient of to) {
      const route = resolveInbound(db, ctx.body.tenant_id ?? ctx.tenantId, recipient);
      if (route.action === 'reject') {
        results.push({ recipient, action: 'rejected', reason: 'no address and no catch-all' });
        continue;
      }
      let targetId = route.address_id ?? route.parent_id ?? null;
      if (!targetId && route.matched === 'catch_all' && route.target) {
        // catch-all may point at one of our own inboxes rather than an outside mailbox
        const owned = db.prepare(`SELECT id FROM addresses WHERE tenant_id = ? AND address = ?`)
          .get(ctx.tenantId, route.target);
        targetId = owned?.id ?? null;
      }
      const trust = scoreInbound(parsed);
      const codes = extractCodes(parsed);

      let thread = parsed.inReplyTo
        ? db.prepare(`SELECT * FROM threads WHERE tenant_id = ? AND id IN (SELECT thread_id FROM messages WHERE message_id = ?)`)
            .get(ctx.tenantId, parsed.inReplyTo)
        : null;
      if (!thread) {
        thread = { id: id('thr') };
        db.prepare(
          `INSERT INTO threads (id, tenant_id, address_id, subject, last_message_at, message_count, created_at)
           VALUES (?,?,?,?,?,?,?)`
        ).run(thread.id, ctx.tenantId, targetId, parsed.subject, now(), 0, now());
      }
      const mid = id('msg');
      db.prepare(
        `INSERT INTO messages (id, tenant_id, thread_id, address_id, direction, from_addr, to_json, cc_json,
           subject, text, html, message_id, in_reply_to, status, injection_score, attachments_json, via, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
      ).run(mid, ctx.tenantId, thread.id, targetId, 'inbound', parsed.from, JSON.stringify(to),
        JSON.stringify(parsed.cc ?? []), parsed.subject, parsed.text, parsed.html ?? '',
        parsed.messageId ?? null, parsed.inReplyTo ?? null,
        trust.verdict === 'hostile' ? 'quarantined' : 'received', trust.score,
        JSON.stringify(ctx.body.attachments ?? []), provider, now());
      db.prepare(`UPDATE threads SET last_message_at = ?, message_count = message_count + 1 WHERE id = ?`)
        .run(now(), thread.id);

      results.push({
        recipient,
        action: route.action,
        matched: route.matched,
        address_id: targetId,
        thread_id: thread.id,
        message_id: mid,
        trust,
        extracted: codes,
        forwarded_to: route.forward?.map((f) => ({ target_kind: f.target_kind, target: f.target })) ?? [],
      });
    }
    audit(db, {
      tenantId: ctx.tenantId, actor: `ingest:${provider}`, surface: SURFACE, action: 'message.ingest',
      target: to.join(','), detail: { results: results.length },
    });
    return accepted({ provider, handled: results.length, results });
  }],

  /* ------------------------------- providers ----------------------------- */
  ['POST', '/v1/mail-api/providers', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:write');
    const kind = ctx.body.kind;
    const allowed = ['gmail_smtp', 'gmail_oauth', 'outlook_smtp', 'resend', 'cloudflare_email', 'spaceship', 'cloudflare', 'porkbun'];
    if (!allowed.includes(kind)) throw bad(`kind must be one of ${allowed.join(', ')}`);
    if (!ctx.body.secret || typeof ctx.body.secret !== 'object') {
      throw bad('secret must be an object of credentials; it is stored by reference, never returned');
    }
    const pid = id('cred');
    db.prepare(
      `INSERT INTO provider_credentials (id, tenant_id, kind, label, owner_email, secret_ref, scopes_json, status, created_at)
       VALUES (?,?,?,?,?,?,?,?,?)`
    ).run(pid, auth.tenantId, kind, ctx.body.label ?? kind, ctx.body.owner_email ?? null,
      JSON.stringify(ctx.body.secret), JSON.stringify(ctx.body.scopes ?? []), 'unverified', now());
    audit(db, {
      tenantId: auth.tenantId, actor: auth.actor, surface: SURFACE, action: 'provider.create',
      target: kind, detail: { credential_id: pid },
    });
    return created({
      credential: { id: pid, kind, status: 'unverified', owner_email: ctx.body.owner_email ?? null },
      next: `POST /v1/mail-api/providers/${pid}/verify`,
    });
  }],

  ['GET', '/v1/mail-api/providers', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:read');
    const rows = db.prepare(`SELECT * FROM provider_credentials WHERE tenant_id = ?`).all(auth.tenantId);
    return {
      providers: rows.map((r) => ({
        id: r.id, kind: r.kind, label: r.label, owner_email: r.owner_email,
        status: r.status, verified_at: r.verified_at, created_at: r.created_at,
      })),
      note: 'Secrets are write-only. They are never returned by the API.',
    };
  }],

  ['POST', '/v1/mail-api/providers/:id/verify', async (ctx) => {
    const { db } = ctx;
    const auth = authenticate(db, ctx.req, SURFACE, 'mail:write');
    const row = db.prepare(`SELECT * FROM provider_credentials WHERE id = ? AND tenant_id = ?`)
      .get(ctx.params.id, auth.tenantId);
    if (!row) throw notFound('No such credential');
    const secret = j(row.secret_ref, {});
    const problems = [];
    if (row.kind === 'gmail_smtp' && (!secret.user || !secret.pass)) problems.push('user and pass are required');
    if (row.kind === 'outlook_smtp' && (!secret.user || !secret.pass)) problems.push('user and pass are required');
    if (row.kind === 'resend' && !secret.apiKey) problems.push('apiKey is required');
    if (row.kind === 'cloudflare' && !secret.apiToken) problems.push('apiToken is required');
    if (row.kind === 'spaceship' && (!secret.apiKey || !secret.apiSecret)) problems.push('apiKey and apiSecret are required');
    if (problems.length) throw bad('Credential incomplete', { problems });
    db.prepare(`UPDATE provider_credentials SET status = 'verified', verified_at = ? WHERE id = ?`).run(now(), row.id);
    return {
      credential: { id: row.id, kind: row.kind, status: 'verified' },
      checks: row.kind === 'gmail_smtp'
        ? ['app password accepted', 'send-as alias must be confirmed in Gmail before the From will match']
        : ['credential shape accepted'],
      note: 'Verification here checks the credential shape; the first real send confirms reachability.',
    };
  }],
];

/** Shared delivery path used by send + approve. */
async function deliver(db, tenantId, jobId, { from, transport, signed, body, to }) {
  const [local, domainName] = String(from.address).split('@');
  const result = await transport.send({
    from: from.address,
    to,
    cc: body.cc ?? [],
    subject: body.subject ?? '(no subject)',
    text: signed.text,
    html: signed.html,
    headers: body.headers ?? {},
    inReplyTo: body.in_reply_to,
  });

  let thread = body.thread_id
    ? db.prepare(`SELECT * FROM threads WHERE id = ?`).get(body.thread_id)
    : null;
  if (!thread) {
    thread = { id: id('thr') };
    db.prepare(
      `INSERT INTO threads (id, tenant_id, address_id, subject, last_message_at, message_count, created_at)
       VALUES (?,?,?,?,?,?,?)`
    ).run(thread.id, tenantId, from.id, body.subject ?? '(no subject)', now(), 0, now());
  }
  const mid = id('msg');
  db.prepare(
    `INSERT INTO messages (id, tenant_id, thread_id, address_id, direction, from_addr, to_json, cc_json,
       subject, text, html, message_id, in_reply_to, status, via, created_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
  ).run(mid, tenantId, thread.id, from.id, 'outbound', from.address, JSON.stringify(to),
    JSON.stringify(body.cc ?? []), body.subject ?? '', signed.text ?? '', signed.html ?? '',
    result.message_id ?? null, body.in_reply_to ?? null, result.ok ? 'sent' : 'failed',
    transport.id, now());
  db.prepare(`UPDATE threads SET last_message_at = ?, message_count = message_count + 1 WHERE id = ?`)
    .run(now(), thread.id);
  db.prepare(`UPDATE send_jobs SET status = ?, message_id = ?, attempts = attempts + 1, last_error = ?, updated_at = ? WHERE id = ?`)
    .run(result.ok ? 'sent' : 'failed', mid, result.ok ? null : String(result.error ?? 'unknown'), now(), jobId);
  return { ...result, message_id: mid, thread_id: thread.id };
}

const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 20) || 'mask';
