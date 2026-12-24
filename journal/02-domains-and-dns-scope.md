# domains, and why the zone is ours

## the two apis stay split

`/v1/domain-api` and `/v1/dns-api` are separate surfaces with separate keys because they
answer different questions. the domain api asks *is this name available, and will somebody
sell it to me*. the dns api asks *what does the world get told about this name*. they fail
differently too: a registrar outage stops new names, a dns bug breaks mail for names that
already work. one key, one job.

the one vendor left is the registrar. `src/providers.py` is now a two-entry table
(spaceship, porkbun) plus a manual handoff, and it exists only because buying a name is
the one step that cannot be self-hosted.

## we serve the zone

the first version of this used each registrar's dns api and wrapped a policy around it.
that was a mistake worth naming: with spaceship, the write endpoint takes the **full
authoritative record set** and deletes anything you omit. a "scoped" write was therefore a
read-modify-write against somebody else's truth, and a dropped request in the middle of
that dance could take a domain's mail offline. cloudflare is friendlier, per-record, but
the policy still lived on our side of a network call that could fail after we had already
promised a change.

so postage serves its own zones. `src/dnsauth.py` answers udp and tcp on 53 from the same
sqlite rows the control api writes. what that buys:

* the records that make mail work are **generated next to the server that needs them**:
  mx, spf, `_dmarc`, and a `p1._domainkey` record built from the key we just minted.
* a scoped write is enforced by the process that answers the query. there is no second
  hop to disagree with us.
* dkim rotation is atomic with publication: one transaction changes the selector and the
  record together.
* `GET /zone` returns the zone as text, so a customer can diff what we serve.

what it costs: if our nameserver is down, the domain is dark. that is why the same process
also runs the mail server (one failure to watch, not two) and why the zone export exists.

## the scope model

four knobs, checked in `policy.py` before a write ever reaches the store:

| knob | what it stops |
|---|---|
| `allowed_types` | an api key minting `MX` or `CNAME` on a domain it only needs for `TXT` verification |
| `allowed_names` | anything outside `agents.*`, or a single named subdomain, or `*` if you mean it |
| `allow_apex` | touching the apex, which is where mail and dmarc live |
| `min_ttl` / `max_ttl`, `max_records` | a key that hammers the zone or sets a 60-second ttl on a mail record |

and on top of that, records with purpose `mx`, `spf`, `dkim`, `dmarc` or `verification` are
protected: a scoped key cannot delete them even when its name and type rules would allow
it. the check is on purpose, not on spelling, so renaming a record does not sneak past it.

`POST /v1/dns-api/domains/{id}/access/check` runs the same decision without writing, which
is what an agent should call before it tries.

## what a verify actually means

`POST /verify` returns two different things and never conflates them:

* `configured` — what our zone says. mx, spf, dkim, dmarc, and whether the registrar is
  delegating to our nameservers.
* `published` — what a resolver can see right now, looked up live.

"configured but not published" is the normal state for the first hour after a domain is
attached, and telling a customer "everything is fine" while the delegation has not
propagated is how you lose their afternoon.

## byo nameservers

`byo_ns` exists for a domain whose dns stays with its current host. same mail server, same
inboxes, same catch-alls; the difference is that we cannot publish anything, so `GET /zone`
becomes a set of records to paste, and dkim rotation becomes a manual step with a window
where both selectors must be live. the recipe's `limits` list says exactly this, because a
recipe that hides its own failure mode is worse than no recipe.
