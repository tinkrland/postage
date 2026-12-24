import { openDb, id, now } from './lib/db.js';
import { mintKey } from './lib/auth.js';
import { createApp } from './server.js';
import { setPolicy } from './lib/policy.js';

const DB_PATH = process.env.POSTAGE_DB || './postage.db';
const PORT = Number(process.env.POSTAGE_PORT || 4319);

export function seed(db) {
  const existing = db.prepare(`SELECT * FROM tenants LIMIT 1`).get();
  if (existing) return { tenantId: existing.id, created: false };

  const tenantId = id('ten');
  db.prepare(`INSERT INTO tenants (id, name, created_at) VALUES (?,?,?)`).run(tenantId, 'satchel', now());

  const agents = [
    { ref: 'satchel:ava-01', name: 'Ava', role: 'research agent' },
    { ref: 'satchel:ops-01', name: 'Operations', role: 'operations agent' },
  ];
  for (const a of agents) {
    db.prepare(
      `INSERT INTO agents (id, tenant_id, ref, display_name, role, brand_json, created_at) VALUES (?,?,?,?,?,?,?)`
    ).run(id('agt'), tenantId, a.ref, a.name, a.role, JSON.stringify({ mark: 'satchel' }), now());
  }

  const keys = {
    domain_api: mintKey(db, { tenantId, surface: 'domain_api', label: 'provisioning' }),
    dns_api: mintKey(db, { tenantId, surface: 'dns_api', label: 'dns worker' }),
    mail_api: mintKey(db, { tenantId, surface: 'mail_api', label: 'satchel runtime' }),
  };
  return { tenantId, created: true, keys };
}

const db = openDb(DB_PATH);
const seeded = seed(db);
const { server } = createApp({ db, tenantId: seeded.tenantId });

server.listen(PORT, () => {
  console.log(`postage backend on http://localhost:${PORT}`);
  if (seeded.created) {
    console.log('\nSeeded tenant: satchel');
    for (const [surface, k] of Object.entries(seeded.keys)) {
      console.log(`  ${surface.padEnd(11)} ${k.key}`);
    }
    console.log('\nIngest secret: ' + (process.env.POSTAGE_INGEST_SECRET || 'dev_ingest_secret'));
  }
});

export { db };
