# what they ship, what we ship

two references, read on 2026-12-25:

* **agentmail** — `docs.agentmail.to`. The documentation is public and specific, so the
  right-hand columns below are what their docs say, not what a landing page claims.
* **openmail** — `openmail.sh/email-for-ai-agents`. Only public pages were readable. Where
  the column says *unverified* it means the marketing implies it and no documentation
  confirmed it. Treat those as questions, not features.

a third, read on 2026-12-29: **zoho mail** — `zoho.com/mail/help/api/`. A hosted suite with a
real REST API (OAuth scopes per user), aliases, catch-all and DKIM in the admin console. Its
free plan is 1 domain and 5 users *without* IMAP/POP/SMTP, which is the clearest example of the
thing this project exists to avoid: the protocol door is a paid feature. Zoho publishes no JMAP,
and nothing in its model is self-hosted, so it is a market reference rather than a peer.

the point of this file is not to keep score. it is to say, line by line, which of these we
run ourselves, which we have and they do not, and which ones are genuinely still missing.

## inbox

| capability | agentmail | openmail | zoho mail | postage |
|---|---|---|---|
| create / read / list / delete an inbox | yes | yes ("one CLI command or API call") | yes — REST API and admin console | yes — `postage inbox new`, `/v1/mail-api/inboxes` |
| inbox on your own domain, or a subdomain of it | yes | yes ("its own address on your domain") | yes | yes — `domain add`, agent subdomain in `recipes` |
| change the main address; the old one becomes an alias | yes | unverified | unknown | yes — `postage address rename` keeps the mailbox id, so history and passwords survive |
| aliases per inbox (max 5 at agentmail) | yes | unverified | yes, but Zoho advises keeping it to 30 or fewer per account | yes, unlimited and as first-class objects |
| per-inbox signature, applied to sends, replies and drafts | yes (text 1k / html 4k) | unverified | yes | yes, tenant-level signature with per-agent ref; inbox-level default still to wire |
| per-inbox metadata (your own key/values) | yes (256 keys) | unverified | unknown | yes — `PATCH /inboxes/{id}` writes `config` |
| display name | yes | unverified | yes | yes (setting stored; used when we build the From header) |
| deactivate an inbox, optionally scheduled | yes | unverified | yes (admin console) | yes — `status: paused / disabled`, scheduled not yet |
| inbox-scoped API keys | yes | unverified | no — OAuth scopes are per user, not per address | **no** — SMTP passwords are per-inbox, API keys are per-tenant |
| Suppression list (hard bounce, complaint, manual) | yes (422 `recipient_suppressed`) | unverified | unknown — bounce handling exists, no public per-address list | yes: learned from 5xx and ARF, refused before the message is built |
| IMAP / SMTP credentials for a human client | yes (12 endpoints) | unverified | yes on paid plans only; the free plan excludes IMAP/POP/SMTP | yes: SMTP 587 + STARTTLS, IMAP 143 + STARTTLS (subset, see below) |
| plus addressing / subaddressing (`base+tag@`) | unverified | unverified | unknown | yes: delivers to the inbox, tag kept as a label |
| send-as grants (an inbox sending as one of its aliases) | unverified | unverified | yes — 'send mail as' in settings | yes: explicit `send_as` grant, never implicit |
| per-inbox submission credentials | yes | yes | unknown | yes: one app password per inbox, aliases cannot authenticate |

## reading mail

| capability | agentmail | openmail | zoho mail | postage |
|---|---|---|---|
| threads as a first-class object | yes | unverified | unknown | yes — `In-Reply-To` + the whole `References` chain |
| list messages with filters | yes | unverified | unknown | yes — inbox, direction, thread, label, unread, archived, `q` |
| search | yes | unverified | yes | yes — subject, body, sender, recipients (`LIKE`, no index yet) |
| pagination | yes (page tokens) | unverified | unknown | yes — keyset on `rowid`, so a new message cannot shift a page |
| read / unread state | yes | unverified | unknown | yes — `PATCH /messages/{id}` |
| labels | yes (manual + "smart labels") | unverified | unknown | manual yes; **no automatic labelling** |
| archive | yes | unverified | unknown | yes |
| attachments on a received message | yes, downloadable | unverified | unknown | yes — extracted to disk, `GET /attachments/{id}` |
| metrics (sent / received / bounced) | yes | unverified | unknown | yes — `/v1/mail-api/metrics` |
| a durable event log you can poll | yes (polling endpoints) | unverified | unknown | yes — `GET /v1/mail-api/events?after=<seq>` |
| push on arrival | webhooks + websockets | webhooks (implied) | unknown | webhooks, HMAC-signed; **no websockets** |

## composing

| capability | agentmail | openmail | zoho mail | postage |
|---|---|---|---|
| send with cc / bcc | yes | "send approved mail" | unknown | yes — bcc never written into headers |
| reply / reply-all / forward helpers | yes | unverified | unknown | reply yes (thread + `In-Reply-To`); forward as a rule, not a verb |
| drafts, editable | yes | unverified | unknown | yes — `draft new / show / send / discard` |
| scheduled send | yes | unverified | unknown | yes — `--at`, queued with `scheduled` status |
| a human review gate before sending | — | yes ("approved mail") | unknown | yes — `requires_review`, `/send-jobs/{id}/approve` |
| attachments on send | yes | unverified | unknown | yes — upload then reference, carried through the draft |
| idempotency keys | yes | unverified | unknown | yes — `idempotency_key` on send |
| mailing lists (subscribe / broadcast) | yes (4 endpoints) | unverified | unknown | **no** |

## the parts a vendor cannot sell you

| capability | agentmail | openmail | zoho mail | postage |
|---|---|---|---|
| runs its own SMTP on port 25 | no | no | unknown | yes |
| authoritative DNS for your zone | no | no | unknown | yes — our process answers the query |
| DKIM keys we generate, rotate, and publish | no | no | unknown | yes, with the previous selector kept published |
| DMARC policy you can tighten per domain | no | no | unknown | yes — `dns policy --dmarc reject` |
| MTA-STS record and policy text | no | no | unknown | yes — record published, policy generated |
| TLS-RPT reporting address | no | no | unknown | yes |
| scoped DNS write API (record types, names, ttl) | no | no | unknown | yes — separate key, refuses what it should |
| register the domain itself | no | no | unknown | yes — registrar adapters, Spaceship / Porkbun |
| six address kinds kept as separate objects | partial (inbox + alias) | partial (inbox) | unknown | yes — inbox, alias, relay, masked, temp, catch-all |
| a distribution alias (one address, several inboxes) | no | no | unknown | yes |
| catch-all with per-domain policy | no | no | yes — admin console, one address per domain | yes |
| quarantine, then release or reject | unverified | unverified | unknown | yes |
| delivery between our own inboxes without the network | n/a | n/a | unknown | yes — local delivery, same thread |

## what is honestly still missing

in order of how much it would cost to add:

1. **JMAP.** IMAP is now implemented (imap4rev1 subset: list, select, fetch, uid
   search/store, append to drafts, expunge, starttls before login). what is left is the
   newer protocol, which an agent would rather speak. the old entry stays for context: an agent is fine with this API; a human who wants a
   mail client is not. JMAP is the smaller, better-shaped job.
2. **inbox-scoped API keys and address changes.** both are containment problems, not
   features: today a tenant key can touch every inbox, and renaming an address means
   creating a new one.
3. **websockets.** a webhook needs a public url; a websocket does not.
4. **mailing lists** (subscribe, unsubscribe, broadcast) — agentmail has them, and for a
   product like satchelize they are the obvious next verb after "send".
5. **automatic labelling.** "smart labels" is an ML feature; a rules table would get most
   of the value for none of the model.
6. **virus scanning.** we score injection attempts, we do not scan binaries.
7. **calendar, browsers, orgs/pods/SCIM, an MCP server, a UI.** all real, none of them mail.

## the honest summary

for the inbox surface an agent actually uses — read, thread, label, search, draft, attach,
send, be told — we are at parity or better, and we own every layer underneath it. the gap
that matters is IMAP/JMAP, because it is the one thing a vendor gives you that you cannot
build by adding an endpoint.

### screening, links and attachments

| capability | agentmail | agentboxd (Homingbox) | zoho mail | postage |
|---|---|---|---|
| link unwrapping (tracking wrapper → destination) | unverified | yes (per the site's copy) | unknown | yes, offline by default: `links.analyze`, `message links` |
| tracking parameter stripping | unknown | unknown | unknown | yes: utm/gclid/fbclid/mc_*/_hs* and 60 more |
| follow the redirect chain | unknown | unknown | unknown | yes, opt-in: `--expand`, because it beacons |
| shortener resolution | unknown | unknown | unknown | no, and it says so rather than guessing |
| text from pdf/office/csv attachments | unknown | yes (local, deterministic) | unknown | yes: pdftotext or a builtin pdf reader, office xml, decode |
| image ocr | unknown | yes | unknown | yes when tesseract is installed; a reason when it is not |
| attachment text is searchable | unknown | unknown | yes | yes: `--q` reaches inside files |
| prompt-injection screening | unknown | yes, model triage, held from the agent | unknown | yes, rules, no model; held as `quarantined` |
| phishing screening | unknown | partial (auth + triage) | unknown | yes: display-name spoof, reply-to, anchor mismatch, punycode, ip, userinfo, programs |
| per-signal reason for the agent | unknown | a warning string | unknown | yes, `reasons` keyed by signal |

