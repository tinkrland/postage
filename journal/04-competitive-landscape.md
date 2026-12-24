# 04 — the competitive landscape, read off the vendor pages

> **read this first.** this research is the reason postage exists, but the product it
> argues for changed after it was written. the field's shape is "rent an inbox per agent,
> $1 to $2 a month each, plus a domain fee". postage does not rent inboxes from anyone: it
> runs the smtp server, the zone and the signing keys, so the per-address cost is zero and
> what you pay with is operations (`06-running-a-mail-server.md`). the pricing below is
> therefore not a list of competitors to undercut. it is a list of what you no longer have
> to buy. what still stands from the research is the gap it found: nobody separates aliases
> from relays from temps from catch-alls, and nobody scopes dns control.

read in december 2026. prices are the vendors' own published numbers; where a figure
comes from an aggregator rather than the vendor, it says so. the point of this file is to
know what is already solved before adding to it.

## the field, by price

| provider | free tier | entry paid | top published | what it actually sells |
| --- | --- | --- | --- | --- |
| **AgentMail** | 3 inboxes, 3,000 emails, 1 domain, 100/day | $20/mo — 10 inboxes, 10k emails, 10 domains | $200/mo — 150 inboxes | the category default: inbox api, threads, labels, drafts, schedule send, webhooks, websockets, SMTP relay, MCP |
| **CarlyEmail** | 3 inboxes, 1,000 emails/mo | paid tiers | — | inbox api + MCP, same job, smaller surface |
| **MachineMail** | free addresses on their domain | — | — | AgentMail-compatible api plus a trust report on every inbound message |
| **Inkbox** | 3 agent identities | $30/mo — 10 identities + a phone number | $200/mo — 100 identities | an agent gets a computer with email, phone, iMessage, WhatsApp |
| **OpenMail** | 3 inboxes, 3,000 emails | €9/mo — 10 inboxes, 10k emails | custom | EU-hosted, reply-first: webhooks and websockets, sender allow/block, attachments parsed to prompt text |
| **Agentboxd** | — | — | — | MCP inboxes with hostile triage and OTP extraction |
| **AtomicMail** | free during open alpha, custom domains free | — | — | agent inbox on open JMAP |
| **InboxAPI** | free on `@inboxapi.ai`, personal use | — | — | CLI-first identity: send, receive, search, reply, forward |
| **Lumbox** | 3 inboxes, 500 received + 100 sent | $9/mo — 10 inboxes | $99/mo — 250 inboxes, 50k sends | inbox plus phone number, OTP parsing |
| **Primitive** | $0 with $5 credits | $13 | $299, metered | YC-backed: universal addresses, hosted functions, bounce processing, IP reputation, CLI |
| **AgenticMail** | self-hosted, open source | — | — | local Stalwart mail server in Docker, plus SMS and phone |
| **Resend Inboxes** | 3 inboxes on every plan (launched 22 Oct 2026) | $20/mo | $350/mo | inboxes bolted onto a transactional sending platform |
| **Nylas Agent Accounts** | 3 accounts, 3,000 emails | $15/mo — 10 accounts | $49 + overage | agent accounts on a mail-sync platform |
| **Google Workspace** | none | $7/seat | $7/seat | a human mailbox, which is not the same product |

fleet cost, from a december 2026 comparison that read 22 vendors' own pages
(`deadsimple.email/compare/pricing.html`): 10 inboxes runs $5 to $30, 100 inboxes $29 to
$250, 500 inboxes $99 to ~$900. the spread is not a discount story, it is five different
definitions of the word "inbox".

## what is already solved

- **create an inbox with one api call.** everyone does it. `POST /inboxes`, get an address.
- **threads, labels, attachments, drafts, scheduled send.** table stakes at AgentMail,
  OpenMail, Resend and Nylas.
- **inbound as an event.** webhook or websocket. OpenMail's reply-first framing is the
  clearest statement of it: email apis were built to blast, this one is built for the reply.
- **MCP and CLI surfaces.** MachineMail, OpenMail, InboxAPI, Agentboxd and Primitive all
  ship one, because the caller is a model.
- **prompt-injection defence.** MachineMail scores every message; Agentboxd triages hostile
  mail and pulls OTPs. this is now a feature of the category rather than a differentiator.

## what nobody separates

read the docs of all of them and one shape repeats: **one object, many flags.** an alias is
an inbox with a parent. a catch-all is a domain setting. a temp address is an inbox with an
expiry. a relay is an alias you promise to delete.

the consequences are visible in the apis:

- **revocation is destructive.** turning off a public address means deleting something the
  mailbox might still need, or leaving it live. no product here has a revocable front door
  whose shutdown provably leaves the mailbox untouched.
- **masks and inboxes share a lifecycle.** a mask that becomes a mailbox acquires storage
  and send rights it should not have.
- **forwarding and acceptance are the same switch.** forwarding rules widen what a domain
  accepts, which is usually not what the person setting them meant.
- **dns is all or nothing.** add a domain and the integration can write anything, or
  nothing. nobody narrows programmatic dns to one record type under one subdomain, and
  nobody keeps the apex locked while a worker writes under `agents.`.

## what postage does differently

1. **six objects with separate lifecycles** (see `01-address-taxonomy.md`). the invariants
   are enforced in one module, not implied by a schema with nullable columns.
2. **two control planes.** `/v1/domain-api` buys, `/v1/dns-api` writes records, with
   different keys and scopes. a key from one is refused by the other.
3. **dns scoped four ways** — type, name/subtree, apex lock, ttl bounds — plus provisioning
   purposes refused outright. `dns check` answers before writing.
4. **routing you can dry-run.** `postage route x@domain` returns the decision and the trace
   that produced it. no other product here exposes why mail went where it went.
5. **a free path, costed honestly.** registrar catch-all in, gmail send-as out, with the
   SPF-alignment and 500/day caveats printed before you commit. the category's floor is
   about $1/inbox/month; this floor is the domain.
6. **review gates on scheduled mail.** a message prepared now and sent later is held in
   `review` until someone approves it. scheduling exists elsewhere; the gate does not.
7. **secrets are write-only.** credentials go in and never come back out of the api.

## what postage does not do, and should not pretend to

- **it is not a mail server.** managed mode needs an inbound endpoint and a sending
  provider. if you want to run the MTA yourself, AgenticMail's Stalwart-in-Docker is the
  honest answer.
- **no ip reputation, no dedicated ips, no suppression list.** deliverability at volume is
  a business, not a feature. postage reports domain-wide auth health and tells you when
  you have outgrown the free path.
- **no human mailbox.** Google Workspace's $7/seat is a different product and always will be.
- **no white-label reselling layer.** AgentMail puts that behind an enterprise contract;
  postage just does not have a frontend to white-label yet.

## the one number worth remembering

at 100 inboxes, the cheapest real plan in the field is $29/mo and the most expensive
published plan that fits is $250/mo, for the same nominal object. the difference is which
of these six things you get to call an address, and whether you can turn one off without
losing something else.
