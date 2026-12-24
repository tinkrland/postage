/**
 * Provisioning recipes. Each one takes a domain from "registered" to
 * "an agent can send and receive", and each states its own cost and caveats
 * up front so nobody discovers the catch after paying.
 */
import { now } from './lib/db.js';
import { bad, notFound } from './lib/http.js';
import {
  provisioningRecords, freeForwardRecords, writeRecords, refreshHealth,
  getDomain, adapterFor,
} from './lib/service.js';

export const RECIPES = {
  /* Full managed path: we run the MX, the agent gets a true inbox. */
  managed: {
    id: 'managed',
    label: 'Managed inboxes',
    summary: 'Postage runs inbound and outbound. True inboxes, aliases, relays, full deliverability handling.',
    cost: 'per-inbox pricing (comparable to AgentMail at $20/mo for 10 inboxes)',
    needs: ['domain', 'managed inbound endpoint', 'sending provider or postage shared IPs'],
    plan(db, domain) {
      return {
        recipe: 'managed',
        mode: 'managed',
        steps: [
          { n: 1, action: 'write_records', detail: 'publish MX, SPF, DKIM and DMARC for the apex and the agent subdomain' },
          { n: 2, action: 'verify', detail: 'confirm all four auth signals resolve' },
          { n: 3, action: 'enable_dns_control', detail: 'turn on scoped programmatic DNS for the agent subdomain only' },
          { n: 4, action: 'provision_inbox', detail: 'create the true inbox per agent' },
        ],
        records: provisioningRecords(domain),
        caveats: [
          'Shared sending reputation means one noisy agent can hurt the whole domain; per-agent throttles are enforced at the send queue.',
          'Apex records are written by provisioning and locked against scoped DNS writes.',
        ],
      };
    },
    apply(db, tenantId, domain, opts) {
      const { dns } = adapterFor(db, tenantId, domain);
      const records = provisioningRecords(domain);
      writeRecords(db, domain, records);
      db.prepare(`UPDATE domains SET mode = 'managed', status = 'active', dns_control = 1, updated_at = ? WHERE id = ?`)
        .run(now(), domain.id);
      const health = refreshHealth(db, domain, records);
      const applied = records.map((r) => ({ ...r, provider: dns.live ? 'live' : 'simulate' }));
      return { recipe: 'managed', applied, health, dns_mode: dns.live ? 'live' : 'simulate' };
    },
  },

  /* The jerryrig: free catch-all forwarding in, BYO Gmail SMTP out. */
  free_forward: {
    id: 'free_forward',
    label: 'Free forwarding + BYO Gmail (the jerryrig)',
    summary:
      'Registrar catch-all forwards everything to a personal inbox; Gmail send-as replies from the domain. No mailbox bill.',
    cost: 'domain only (Spaceship catch-all is free, Porkbun gives 20 forwarding addresses free)',
    needs: ['domain at Spaceship or Porkbun', 'a Google account with 2-Step Verification for an app password'],
    plan(db, domain, opts = {}) {
      const googleUser = opts.google_user || 'your-personal@gmail.com';
      return {
        recipe: 'free_forward',
        mode: 'forward_only',
        steps: [
          { n: 1, action: 'registrar_catch_all', detail: `forward *@${domain.name} to ${googleUser}` },
          { n: 2, action: 'google_send_as', detail: `add ${googleUser} send-as for the agent address and paste the confirmation code` },
          { n: 3, action: 'dns_auth', detail: 'publish Google DKIM, SPF for Google, DMARC at p=none' },
          { n: 4, action: 'byo_smtp', detail: 'store the app password as an SMTP credential and route replies through it' },
          { n: 5, action: 'file_inbound', detail: 'import each forwarded message into the agent thread via the Gmail API' },
        ],
        records: freeForwardRecords(domain, { googleUser }),
        caveats: [
          'Forwarding breaks SPF alignment on the original sender, so forwarded mail can land in spam. SRS or a forwarding-aware MX is the fix, and neither is free.',
          'Gmail send-as sends at most about 500 messages a day and adds a "on behalf of" hint in some clients unless DKIM matches.',
          'POP fetch ("Check mail from other accounts") is being removed on the web in January 2027, so inbound filing uses the Gmail API import path, not POP.',
          'No bounce handling: a bad recipient silently disappears. That is the trade for zero cost.',
          'One owner mailbox means no per-agent isolation. Anything an agent reads, the owner could also read.',
        ],
      };
    },
    apply(db, tenantId, domain, opts = {}) {
      const googleUser = opts.google_user;
      if (!googleUser) throw bad('google_user is required for the free_forward recipe');
      const records = freeForwardRecords(domain, { googleUser });
      writeRecords(db, domain, records);
      db.prepare(
        `INSERT INTO catch_alls (domain_id, action, target, enabled, updated_at) VALUES (?,?,?,?,?)
         ON CONFLICT(domain_id) DO UPDATE SET action=excluded.action, target=excluded.target, enabled=excluded.enabled, updated_at=excluded.updated_at`
      ).run(domain.id, 'forward', googleUser, 1, now());
      db.prepare(`UPDATE domains SET mode = 'forward_only', status = 'active', dns_control = 0, updated_at = ? WHERE id = ?`)
        .run(now(), domain.id);
      const health = refreshHealth(db, domain, records);
      return {
        recipe: 'free_forward',
        applied: records,
        catch_all: { target: googleUser, enabled: true },
        health,
        next: [
          `verify ${googleUser} owns the Google account`,
          'create the app password, then POST it to /v1/mail-api/providers as kind=gmail_smtp',
          'send a test message and confirm the From shows the agent address',
        ],
      };
    },
  },

  /* Customer keeps their DNS; postage only hands over the record set. */
  byo_dns: {
    id: 'byo_dns',
    label: 'Bring your own DNS',
    summary: 'The domain stays where it is. Postage returns the records and verifies them; it never writes DNS.',
    cost: 'same as managed, minus registrar handling',
    needs: ['domain at any registrar', 'someone able to paste records'],
    plan(db, domain) {
      return {
        recipe: 'byo_dns',
        mode: 'byo_dns',
        steps: [
          { n: 1, action: 'hand_off_records', detail: 'customer publishes the record set' },
          { n: 2, action: 'verify', detail: 'postage polls until all four signals resolve' },
          { n: 3, action: 'provision_inbox', detail: 'create inboxes once verification passes' },
        ],
        records: provisioningRecords(domain),
        caveats: ['Verification can take as long as the customer DNS TTL allows.'],
      };
    },
    apply(db, tenantId, domain) {
      const records = provisioningRecords(domain);
      writeRecords(db, domain, records);
      db.prepare(`UPDATE domains SET mode = 'byo_dns', status = 'active', dns_control = 0, updated_at = ? WHERE id = ?`)
        .run(now(), domain.id);
      const health = refreshHealth(db, domain, records);
      return { recipe: 'byo_dns', applied: records, health };
    },
  },
};

export function recipeFor(name) {
  const r = RECIPES[name];
  if (!r) throw notFound(`No recipe "${name}". Known: ${Object.keys(RECIPES).join(', ')}`);
  return r;
}
