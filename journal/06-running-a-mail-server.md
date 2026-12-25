# running a mail server

this is the file to read before deciding postage is cheaper than agentmail. it is cheaper.
it is not free, and what you pay with is attention.

## what we now own, concretely

| job | who does it | what breaks if it stops |
|---|---|---|
| accept mail for a domain | our smtp on :25 | senders get 4xx/5xx and retry, then give up |
| answer the zone | our dns on :53 | the whole domain goes dark: no mx, no dkim, nothing |
| prove the mail is ours | our dkim keys, rotated in `dnsauth` | gmail puts us in spam, dmarc fails |
| hand mail to the recipient | our smtp client on :25 | mail sits in `outbound_queue` |
| hold the mail | one sqlite file | everything, and there is no second copy |

one process does all five. that is a strength (no network hop between a dkim key and the
zone that publishes it) and a single point of failure (one process does all five).

## the four things that actually bite

**1. port 25.** most clouds block outbound 25 on new accounts, some block inbound too.
check before you promise anyone mail. if outbound is blocked, `POSTAGE_SMARTHOST` sends
through somebody else's relay and that leg is no longer yours; if inbound 25 is blocked,
nothing works and no configuration fixes it.

**2. ip reputation.** a fresh ip has no history. gmail and outlook score senders, and a
new ip sending to strangers lands in spam regardless of perfect spf, dkim and dmarc.
what helps: publish all three from day one, send to people who open and reply, keep volume
low and steady, and watch `outbound_queue` for 4xx patterns. what does not help: retrying
harder, or sending more.

**3. reverse dns.** set the ptr for your ip to the mail hostname. without it, large
receivers either reject or score you down, and there is nothing in this codebase that can
compensate. it is a field in your hosting panel.

**4. blocklists.** check the big ones monthly. an ip that was used before you got it may
already be listed, and that is not something a code change fixes.

## the honest limits of this implementation

* **no imap, no jmap.** agents talk smtp and the json api. a human who wants thunderbird
  cannot connect yet. this is the biggest gap and the next thing to build.
* **no spam filter.** `trust.py` scores prompt injection and extracts codes; it does not
  classify spam. a catch-all on a public domain will collect garbage, and there is no
  bayes layer to stop it.
* **single node.** sqlite, one process, one disk. fine for thousands of inboxes, not for
  a second datacenter. the schema is portable to postgres when that day comes.
* **the certificate is yours to provide.** starttls runs on both listeners, and submission
  refuses AUTH until the upgrade. but nothing here fetches a certificate: a self-signed one
  is fine between servers (opportunistic tls does not verify) and useless on a public
  submission port, where every client checks. point `POSTAGE_TLS_CERT` at a real pair.
* **attachments** are stored as text with the raw message; large binaries want object
  storage instead.
* **a webhook that nobody answers** is retried for about an hour and then dropped into
  `webhook_deliveries` as `dead`. there is no replay command yet; the payload is there in
  the table when you want one.

## the three things that stop a first boot

learned by running it on a fresh vm, in this order:

1. **port 53 is already taken.** every modern distro runs a stub resolver on 127.0.0.53
   that also grabs 0.0.0.0:53. `systemctl disable --now systemd-resolved` and point
   `/etc/resolv.conf` at a public resolver, or your zone never binds.
2. **port 25 and 53 need root.** the mail and dns listeners are privileged ports, so the
   process runs as root or with the capability set. the api on 4319 does not.
3. **the guest user is not root.** `~/.postage/postage.db` as `tenki` and the same path as
   root are two different databases, and the symptom is a mail server that "works" while
   every check reads an empty store.

## the operations calendar

| when | what |
|---|---|
| every minute | `postage queue drain` (mail, then webhooks; backoff, gives up after 6) |
| hourly | `postage temp gc` to drop expired throwaway mailboxes |
| monthly | check the blocklists, rotate dkim (`POST /v1/dns-api/…/dkim/rotate`) |
| before rotating dkim | publish the new selector, wait a week, then retire the old one |
| daily | back up the sqlite file. it is the entire product |

## backups

one file, plus the dkim private keys inside it. lose it and you lose the mail *and* the
ability to verify what you already signed. copy it with `sqlite3 postage.db ".backup"`,
not `cp`, because WAL is on.

## when to stop self-hosting

if you need imap for humans, if your host blocks 25, or if you are sending more than a
few thousand messages a day to strangers, the economics flip: a managed inbox api at
$1/inbox is cheaper than the hours you will spend on reputation. postage's answer to that
is not to pretend otherwise. it is that the control plane (kinds, scoping, routing,
credentials) is the part that was missing from the market, and that part stays useful even
if the last mile moves to a relay.
