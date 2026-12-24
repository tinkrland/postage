# postage

email infrastructure for agents, owned end to end. postage **is** the mail server: it
answers on port 25, it serves the zone its own records live in, it signs with keys it
generated, and it delivers straight to the recipient's mx. no per-inbox vendor, no relay
in the middle, no account limit except the size of the disk.

```
smtp :25  ─┐
submission :587 ─┤
dns :53 ────┼──►  postage  ──►  sqlite store (messages, addresses, queue, zones)
api :4319 ──┘         │
                      └──►  outbound: resolve mx → port 25 → signed message
```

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
  signatures, sending with a review gate, threads, smtp passwords, and `POST
  /v1/mail-api/route` which explains in a trace why a given address would or would not
  receive mail.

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
those), spam filtering beyond the trust score, multi-node delivery, and a ui. the tests
cover the mail path end to end over real sockets, including dkim verification on the far
side of the wire.

## where the thinking is

`journal/` holds the reasoning: the address taxonomy, the dns scope model, the competitive
field as of december 2026, what running a mail server actually costs you, and how this
plugs into satchel's `/contact/email`.
