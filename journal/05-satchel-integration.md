# 05 — backing satchel's contact/email page

satchel's `/contact/email` page lists eight things and says plainly that domain ownership,
dns records and provider setup belong in the provisioning flow, and that nothing is
provisioned today. this file maps each of those eight to the endpoint that answers it, so
the page can stop being a preview.

the page's own state string is honest: `provisioning not connected`. the payload below is
what would replace it.

## the payload the page renders

```
GET /v1/mail-api/identity/satchel:ava-01        (mail_api key)
```

```json
{
  "agent_ref": "satchel:ava-01",
  "primary_address": "ava@agents.yourdomain.dev",
  "addresses": [ { "kind": "inbox",  "address": "ava@agents.yourdomain.dev", "can_send": true },
                 { "kind": "alias",  "address": "research@agents.yourdomain.dev", "parent_id": "addr_..." },
                 { "kind": "relay",  "address": "hello@agents.yourdomain.dev", "status": "active" } ],
  "domains": [ { "name": "yourdomain.dev", "mode": "managed", "dns_control": true,
                 "deliverability": { "mx": "present", "spf": "present", "dkim": "present",
                                     "dmarc": "present", "reputation": "ready" } } ],
  "signatures": [ { "name": "ava", "is_default": 1, "white_label": 1 } ],
  "provisioning": { "state": "connected", "since": "2026-12-24T11:20:00Z" }
}
```

`provisioning.state` is `not_connected` with a `next` hint until the agent has a true
inbox, so the page's placeholder is a real state rather than a hardcoded sentence.

## the eight features

**01 dedicated inboxes on your domain.** `POST /v1/mail-api/inboxes` with `agent_ref` and
`domain`. the inbox lands on the agent subdomain (`ava@agents.yourdomain.dev`) unless
`use_apex` is set, which keeps agent mail off the human apex. domain ownership, dns and
provider setup are `/v1/domain-api/domains/{id}/provisioning/{recipe}` — a plan first,
then apply, so the page can show the record set before anything is written.

**02 domain-wide reputation.** `GET /v1/domain-api/domains/{id}` returns `deliverability`
from `domain_health`: mx, spf, dkim, dmarc, reputation, bounce and complaint rate. it is
deliberately one row per domain, not per agent, because that is how reputation actually
works. per-agent throttles live in the send queue instead.

**03 alternate inbox aliases.** `POST /v1/mail-api/aliases` with `inbox_id` and
`local_part`. `research@` and `operations@` resolve to the same inbox and the same thread,
so the agent keeps one identity while holding several role addresses. the alias cannot
send and cannot outlive the inbox, which is what keeps the primary address meaningful.

**04 email forwarding.** `POST /v1/mail-api/forwarding/rules` with `address_id` (rule for
one address) or `domain` (rule for the domain). targets are `external_email`, `inbox` or
`webhook`. rules run after routing, so they copy mail rather than accept it.

**05 custom relay addresses.** `POST /v1/mail-api/relays`, then
`PATCH /v1/mail-api/addresses/{id}/status {"status":"disabled"}`. replies leave through
the relay that received them (`reply_via`), and shutting it down leaves the inbox's address
and history intact.

**06 scheduled emails with a review step.** `POST /v1/mail-api/messages` with
`scheduled_at` puts the job in `review` (not `scheduled`). `POST
/v1/mail-api/send-jobs/{id}/approve` releases it. that is the page's "review step before a
message leaves", enforced in the queue rather than by ui convention.

**07 white-label signatures.** `POST /v1/mail-api/signatures` with `white_label: true`
(default). a signature whose text carries a satchel mark is refused, with a probe that
ignores addresses and domains so `yourdomain.dev` does not trip it.

**08 one conversation history.** inbound and outbound both write to `threads` and
`messages`, keyed on the counterparty, and alias or relay mail is filed on the inbox behind
it. `GET /v1/mail-api/threads/{id}` returns the whole exchange in order.

## what satchel still owns

- the identity card itself: one agent across email, phone (heyphony), socials and a2a.
  postage only knows `agent_ref` and hands back addresses.
- the rendering. this is a backend: no pages, no components.
- the decision to charge for it. postage reports what each recipe costs; it does not bill.

## the sibling boundary

heyphony gives an agent a phone number on a self-hosted softphone; postage gives it an
address on a domain it controls. both are "adapt the human infrastructure, do not replace
it", and both are jerryrigged on purpose: heyphony buys a number for about a dollar a
month, postage can run a domain with no mailbox bill at all. neither one owns the person
record. that stays with satchel.
