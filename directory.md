# directory: how to read this repo

two kinds of file, kept apart on purpose. a `journal/` entry is the argument; a `.py` is
the work. when behaviour changes, both move in the same commit.

```
  readme.md                  what postage is, and what it costs to own it
  directory.md               this map
  requirements.txt
  bin/postage                run it without installing anything
  deploy/
    Dockerfile               one image: smtp + submission + dns + api in one process
    docker-compose.yml       ports 25/587/53/4319, one volume, env you must set
    .env.example
    luxor_deploy.py          spin the whole stack on a real vm and prove it answers
  src/
    cli.py                   every operation, one shot, json out
    api.py                   three http surfaces with three keys
    config.py                bootstrap: tenant, keys, ingest secret
    db.py                    sqlite schema, explicit about the address kinds
    addresses.py             the taxonomy and its invariants + smtp credentials
    routing.py               resolution order, with a trace you can read
    imap.py                  imap4rev1 subset: mailboxes as where clauses, flags as state
    suppression.py           the addresses we must not write to again, and why
    jmap.py                  tier one: session, mailboxes as views, query, get, changes, push
    smtpd_in.py              the smtp server: inbound :25 and submission :587, starttls
    tls.py                   the certificate, and why auth waits for the upgrade
    delivery.py              outbound: mx lookup, direct-to-mx, queue, retries, bounces
    dkimauth.py              key generation, relaxed/relaxed signing, verification
    dnsauth.py               authoritative dns: zone generation, serving, scoped writes
    policy.py                what a scoped dns key is allowed to touch
    domains.py               domains, records, auth health
    recipes.py               selfhosted | byo_ns | forward_out, as data
    registrar.py             buying a name (the only outside vendor left)
    providers.py             registrar facts. no email vendors any more
    sending.py               build, sign, store, queue; ingest for inbound
    mime.py                  build/parse, and the text/html helpers everyone shares
    attachments.py           bytes on disk, a safe label, and a path that cannot escape
    drafts.py                compose now, send later, through the same send path
    events.py                the ordered log an agent polls instead of missing things
    webhooks.py              signed push of inbound mail, with retries and a dead letter
    trust.py                 injection scoring and otp extraction
  tests/
    test_taxonomy.py         each kind's invariants
    test_routing.py          precedence, including subdomain catch-alls
    test_dns_policy.py       the scope engine
    test_api.py              the three surfaces over http
    test_smtp_e2e.py         real sockets: inbound, submission, starttls, signed delivery
    test_threading.py        in-reply-to, references chains, and an agent's own replies
    test_webhooks.py         real http receiver: signature, retries, dead letters
    test_inbox_features.py   read state, labels, keyset paging, drafts, attachments,
                             event cursor, distribution aliases, zone policy
  journal/
    01-address-taxonomy.md   why five kinds and not one with flags
    02-domains-and-dns-scope.md  the zone is ours, so the scope is enforceable
    03-the-free-path.md      the legacy forward-out recipe, and why it is not the product
    04-competitive-landscape.md  the field as of december 2026
    05-satchel-integration.md    how /contact/email maps onto these endpoints
    06-running-a-mail-server.md  what owning this actually costs
    07-conversations-and-push.md why a thread is the unit, and why webhooks beat polling
    08-parity-is-the-floor.md    what an agentmail-shaped inbox taught us, and what it cannot
  prototype-node/            the first spike, reference only, not imported
