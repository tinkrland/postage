# postage

email infrastructure for agents, owned end to end. postage **is** the mail server: it
answers on port 25, it serves the zone its own records live in, it signs with keys it
generated, and it delivers straight to the recipient's mx. no per-inbox vendor, no relay
in the middle, no account limit except the size of the disk.

```
smtp :25  ─┐                    ┌── inbound ──► thread ──► webhook (signed) ──► agent
submission :587 ─┤  postage  ──► sqlite store (messages, threads, addresses,
imap :143 ───────┼──►   │                          queue, zones, webhooks)
dns :53 ────┼──►   │
api :4319 ──┘      └── outbound ──► resolve mx ──► port 25 ──► dkim-signed message
```

three things an agent needs from mail, and they are three different mechanisms:
**a conversation** (a thread is what it reads, not a message), **a push** (a signed
webhook, because polling is a tax), and **a credential** (smtp with starttls, or a key
for the api).

## the six things, kept apart

the reason to build this rather than rent an inbox api is that "an email address" is
five different products wearing one word. postage keeps them separate in the schema, in
the routing order, and in the cli.

| kind | storage | can send | lives until | what it is for |
|---|---|---|---|---|
| `inbox` | its own | yes | you delete it | a mailbox with threads, history and a password |
| `alias` | the inbox behind it | no | the inbox goes | research@ and ops@ landing in one place |
| `relay` | none | no | you switch it off | a public front door you can close without losing mail |
| `masked` | none | replies only | you switch it off | a per-use address that hides the real destination |
| `temp` | its own, briefly | no | expiry passes | a throwaway that can be promoted if it matters |

and two things that are *not* addresses:

* `catch_all` — policy for mail that matched nothing, scoped to a domain **or one
  subdomain**, because `agents.example.com` and `example.com` are different decisions.
* `forward_rule` — a copy step applied after routing, not a way to receive.

`postage kinds` prints this table from the code that enforces it, so the docs cannot drift.

## run it

```bash
cp deploy/.env.example .env && edit it          # your public ip, mail host, secret
docker compose -f deploy/docker-compose.yml up -d --build

docker compose -f deploy/docker-compose.yml exec postage \
  python3 -m src.cli domain add satchelpost.dev
docker compose -f deploy/docker-compose.yml exec postage \
  python3 -m src.cli domain provision satchelpost.dev selfhosted
```

then point the domain's nameservers at `ns1.postage.email` / `ns2.postage.email` (the
provisioning output prints them). without docker:

```bash
pip install -r requirements.txt
./bin/postage init
./bin/postage serve --host 0.0.0.0        # api + smtp + dns in one process
```

## give an agent a mailbox

```bash
postage inbox new --agent satchel:ava-01 --domain satchelpost.dev
#   ava@agents.satchelpost.dev  (agent inboxes land on the agents subdomain)
postage alias new ava@agents.satchelpost.dev research      # research@… files on the same inbox
postage relay new ava@agents.satchelpost.dev hello --purpose "public contact"
postage password new ava@agents.satchelpost.dev            # smtp submission, shown once
```

the agent then talks standard smtp:

```
host smtp.postage.email  port 587  starttls  user ava@agents.satchelpost.dev
```

starttls is not optional. before the upgrade the server does not even advertise AUTH, and
an AUTH attempt gets `538 5.7.11 starttls is required`. a password typed into a plaintext
submission port is a password sent in the clear, so the server refuses instead of warning.

no sdk is required to send mail, which is the point of owning the server. the json api
exists for everything smtp cannot express: creating addresses, scoping dns, approving a
scheduled message.

## the api, in three surfaces

three keys, three jobs. a key for one surface cannot touch another.

* `/v1/domain-api` — buy a name, attach one you already own, provision it, hand off to a
  browser when a registrar has no api for that tld.
* `/v1/dns-api` — records, the zone as text, dkim rotation, and the scope that limits all
  of it: allowed types, allowed names, apex on or off, ttl bounds, record cap. provisioning
  records (mx, spf, dkim, dmarc) are never deletable through a scoped key.
* `/v1/mail-api` — inboxes, aliases, relays, masked, temps, catch-alls, forward rules,
  signatures, sending with a review gate, threads, smtp passwords, webhooks, and `POST
  /v1/mail-api/route` which explains in a trace why a given address would or would not
  receive mail.

## hearing about mail

polling is a tax on every agent. register a url instead and postage posts to it:

```bash
postage webhook add --url https://satchelize.app/hooks/postage --label satchel
#   whsec_…   shown once
postage webhook test --endpoint-id whk_…    # prove the receiver verifies
postage queue drain                          # the one cron line: mail, then webhooks
```

the body is frozen at enqueue time, so a retry tomorrow sends what happened today, and
`X-Postage-Signature: sha256=<hmac>` is computed over the exact bytes posted. retries back
off 2, 4, 8, 16, 32 minutes and stop after six attempts. plaintext http is refused off
loopback: a webhook carrying someone's mail is not the place for it.

## what an agent gets from an inbox

read it, thread it, label it, search it, draft in it, attach to it, send from it, and be
told when it changes:

```bash
postage message list --inbox ava@agents.satchelpost.dev --unread --q invoice
postage message mark msg_… --read --label finance
postage draft new --from ava@agents.satchelpost.dev --to dana@example.com \
        --subject "your quote" --text "attached" --attachment att_…
postage draft send drf_… --review          # a human approves before it leaves
postage events --after 41                  # everything since the last thing you saw
postage metrics --inbox ava@agents.satchelpost.dev
```

attachments are extracted on arrival and streamed on `GET /v1/mail-api/attachments/{id}`.
the name the sender chose is a label, never a path. `features.md` is the line-by-line
comparison with agentmail and openmail, including the seven things still missing.

## one inbox, many addresses, one identity

`base+tag@domain` is the same mailbox as `base@domain`. the tag is kept as a label rather
than thrown away, because "which signup was this" is the only reason to hand one out:

```
$ postage message list --inbox ava@agents.satchelpost.dev --label signup42
```

postfix calls this `recipient_delimiter` and strips the tag; we keep it. a tag never
creates an address, so a plus address is not a way to sneak past provisioning.

sending is a different resource from receiving. each inbox has its own submission
credential, and that credential proves which inbox you are, not which address you may
speak as:

```
$ postage smtp-setup ava@agents.satchelpost.dev --password
  smtp  mx.postage.email:587  starttls required  username ava@agents.satchelpost.dev
  imap  mx.postage.email:143  starttls required  username ava@agents.satchelpost.dev

$ postage smtp-setup research@agents.satchelpost.dev
  error: an alias does not authenticate or send; it is receive-only by design

$ postage send-as add ava@agents.satchelpost.dev research@agents.satchelpost.dev
  envelope sender is now allowed; it still has no password of its own
```

an alias is receive-only until it is granted, an inbox sends as itself, and a sibling
inbox's address is refused even with a valid password. `journal/10` records which open
source server each of those rules came from.

## jmap, the agent door

imap is there for a human with a mail client; jmap is there for anything that would rather
speak json. one session document, batched calls, and a state string for sync:

```
$ curl -u ada@agents.satchelpost.dev:$APP_PASSWORD https://mx.example/.well-known/jmap
{ "accounts": { "addr_...": { "name": "ada@agents.satchelpost.dev" } },
  "apiUrl": "https://mx.example/jmap/api", "state": "s41" }

$ curl -u ... -X POST https://mx.example/jmap/api -d '{
    "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
    "methodCalls": [
      ["Email/query", {"accountId": "addr_...", "filter": {"inMailbox": "inbox"}}, "q"],
      ["Email/get", {"accountId": "addr_...", "#ids": {"resultOf": "q", "name": "Email/query",
                                                        "path": "/ids"}}, "g"]]}'
```

tier one is read and sync: session, mailboxes (labels included, as views), query, get, thread,
changes, download and an SSE state stream. writing and submission are tier two, and the
unimplemented methods say so.

## a rename keeps the mailbox

```
$ postage address rename ava@agents.satchelpost.dev ada
{ "inbox": "ada@agents.satchelpost.dev",
  "previous": "ava@agents.satchelpost.dev",
  "old_address_is_now": { "address": "ava@agents.satchelpost.dev", "kind": "alias" },
  "history_kept": true }
```

the row keeps its id, so threads, attachments and app passwords survive; the old spelling
becomes a receive-only alias pointing at the same inbox. a rename stays on the same domain:
moving to another domain is a new inbox, because the DKIM key and the history belong to the
old one.

## read it before the agent does

every message is screened on arrival, with no model call anywhere in the path:

```
$ postage message screen msg_6f4dcad9f4694c66
{ "verdict": "hostile", "held": true, "labels": ["ai:injection-risk", "phish"],
  "signals": ["credential_page", "injection", "link_lookalike", "reply_to_mismatch"],
  "reasons": { "link_lookalike": "a link points at paypa1-secure.example, which imitates paypal", ... } }

$ postage message links msg_6f4dcad9f4694c66
{ "links": [ { "url": "https://www.google.com/url?q=https%3A%2F%2Fpaypa1-secure.example%2Flogin&utm_source=mail",
               "clean": "https://paypa1-secure.example/login",
               "tracking_removed": ["utm_source"], "signals": ["lookalike:paypal"] } ] }

$ postage attachment text att_2196898bcb304414
{ "filename": "invoice.pdf", "method": "pdf_builtin", "chars": 412, "text": "Invoice 42 total 900" }
```

unwrapping a wrapper is a string operation, so it runs on every message and cannot act as
a beacon. following the chain is `--expand`, because that one tells the sender you opened
the mail. a hostile message is held rather than delivered, and search reaches inside
attachments because their text was read when they arrived.

## the mailbox a person can open

`postage serve` also answers imap on 143. it is an imap4rev1 subset, chosen by what a real
client does rather than what the rfc allows:

```
$ openssl s_client -quiet -starttls imap -connect localhost:143   # or just point thunderbird at it
a1 LOGIN ava@agents.satchelpost.dev <app-password>
a2 LIST "" "*"          -> INBOX, Sent, Drafts, Archive, Quarantine, and every label
a3 SELECT INBOX         -> EXISTS, UIDVALIDITY, UIDNEXT
a4 UID SEARCH UNSEEN
a5 UID FETCH 7 (ENVELOPE BODY.PEEK[])
a6 UID STORE 7 +FLAGS (\Seen)
a7 APPEND Drafts (\Draft) {n}
```

the mapping is the part worth knowing, because the store is not a maildir: a mailbox is a
where clause, `\Seen` is `read_at`, `\Flagged` and `\Deleted` are labels, and a UID is
the message rowid, so it is monotonic, stable and never reused. mail you mark seen in
thunderbird is seen in the api, and a draft written in the api appears in Drafts.

what it does not do: no server-side copy or move, no `CONDSTORE`, no `IDLE` (poll, or use
the webhook), no subfolders. those are honest omissions, listed in `features.md`.

## conversations, not messages

a reply joins the thread its `In-Reply-To` names, or failing that the last id in its
`References` chain, which is the case a single-hop lookup gets wrong. an agent's own
answers land in the same thread, so `GET /v1/mail-api/threads/{id}` reads like a
conversation instead of a pile.

## what it costs

nothing per address. a $5 vps holds thousands of inboxes. what you pay instead:

* **an ip with a reputation.** new ip, no history, and gmail will be suspicious for a
  while. warm it up, publish dmarc, watch the queue.
* **port 25.** some hosts block it outbound. `POSTAGE_SMARTHOST` exists for that, and
  using it means that leg is no longer yours.
* **your own operations.** backups of one sqlite file, a cron for `postage queue flush`,
  and log rotation. `journal/06` is the honest list.

## what is not here yet

imap and jmap (agents use the api and smtp; a human who wants a mail client needs one of
those), mailing lists, automatic labelling, virus scanning, spam filtering beyond the trust
score, multi-node delivery, and a ui. `features.md` tracks each of these honestly. the starttls
certificate is loaded from disk, not obtained: there is no acme client here, so a public
submission port wants a real certificate pointed at by `POSTAGE_TLS_CERT`. the tests
cover the mail path end to end over real sockets, including dkim verification on the far
side of the wire.

## where the thinking is

`journal/` holds the reasoning: the address taxonomy, the dns scope model, the competitive
field as of december 2026, what running a mail server actually costs you, and how this
plugs into satchel's `/contact/email`.
