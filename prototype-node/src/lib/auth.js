/**
 * API keys are per-surface. A key minted for the DNS API cannot touch domains
 * or mail, which is the whole point of keeping the two control planes apart.
 */
import { createHash, randomBytes } from 'node:crypto';
import { id, now } from './db.js';
import { unauth, forbidden } from './http.js';

export const SURFACES = {
  domain_api: ['domains:read', 'domains:write', 'domains:register', 'domains:transfer'],
  dns_api: ['dns:read', 'dns:write', 'dns:policy'],
  mail_api: ['mail:read', 'mail:write', 'mail:send', 'mail:provision'],
};

export function mintKey(db, { tenantId, surface, label, scopes }) {
  if (!SURFACES[surface]) throw new Error(`Unknown surface ${surface}`);
  const prefix = surface.replace('_api', '');
  const secret = `${prefix}_${randomBytes(24).toString('base64url')}`;
  const granted = scopes?.length ? scopes.filter((s) => SURFACES[surface].includes(s)) : SURFACES[surface];
  db.prepare(
    `INSERT INTO api_keys (id, tenant_id, surface, prefix, key_hash, scopes_json, label, created_at)
     VALUES (?,?,?,?,?,?,?,?)`
  ).run(id('key'), tenantId, surface, prefix, hash(secret), JSON.stringify(granted), label ?? null, now());
  return { key: secret, surface, scopes: granted };
}

const hash = (s) => createHash('sha256').update(s).digest('hex');

export function authenticate(db, req, surface, requiredScope) {
  const header = req.headers['authorization'] || '';
  const bearer = header.startsWith('Bearer ') ? header.slice(7).trim() : null;
  const raw = bearer || req.headers['x-api-key'];
  if (!raw) throw unauth();
  const row = db.prepare(`SELECT * FROM api_keys WHERE key_hash = ?`).get(hash(raw));
  if (!row) throw unauth('API key not recognised');
  if (row.revoked_at) throw unauth('API key revoked');
  if (row.surface !== surface) {
    throw forbidden(`This key is for the ${row.surface} surface, not ${surface}`, {
      hint: 'Domain registration and DNS management use separate APIs on purpose.',
    });
  }
  const scopes = JSON.parse(row.scopes_json);
  if (requiredScope && !scopes.includes(requiredScope)) {
    throw forbidden(`Key is missing scope ${requiredScope}`, { granted: scopes });
  }
  db.prepare(`UPDATE api_keys SET last_used_at = ? WHERE id = ?`).run(now(), row.id);
  return { tenantId: row.tenant_id, keyId: row.id, surface, scopes, actor: `${row.surface}:${row.id}` };
}
