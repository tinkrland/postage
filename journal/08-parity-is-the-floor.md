# parity is the floor

the instruction was to keep what agentmail and openmail do for inboxes and go past them on
dns and aliases. this is what that turned into, and the two things it taught me.

## what "keep their features" actually meant

reading the agentmail docs end to end, the inbox surface is not exotic. it is:

* an inbox as a resource with settings on it (signature, metadata, display name, status)
* threads and messages with read state, labels, search, paging
* drafts, scheduled sends, attachments, idempotency
* being told something arrived, by webhook or by polling
* metrics

none of that is a moat. it is table stakes, and half of it we had already. the honest gaps
were: drafts, attachments, read state and labels, a search that filters, a paging cursor
that does not skip rows, a per-inbox webhook, and something to poll. those are the seven
things this round added, plus the zone work below.

## the three bugs that writing it exposed

**paging on `created_at` is broken and looks fine.** the first version keyed pages on
`(created_at, id)`. sqlite timestamps are second-granular, so a burst of mail shares a
timestamp, and `id` is random hex, so "everything before this row" was arbitrary. the test
that caught it delivers a message *in the middle of paging* and asserts it does not appear
inside an already-fetched page. keyset on `rowid` fixes it because rowid is monotonic per
insert.

**rotating a dkim key deletes the old record and breaks mail already in flight.** the old
code removed every `dkim` record and published the new selector. anything signed a minute
earlier and still in a queue stops verifying, and the sender gets blamed. rotation now
keeps the previous selector published and drops the oldest first, so verification survives
a rotation. the selector counter also had to become monotonic: it was `count + 1`, and
since rotation deletes keys, it reused `p1` with a different key. a resolver caching that
name would then verify nothing.

**an attachment filename is hostile input.** `Content-Disposition` arrives with `../../`,
with null bytes, with a 400-byte name, with a right-to-left override that renders
`invoice.exe` as `invoice.txt`. the stored path is the attachment id, and the sender's name
is kept as a label. the test uses `../../etc/passwd` and asserts the file is stored as an
id and labelled `passwd`.

## what a vendor cannot give you, and now exists here

the second half of the instruction was dns and aliases. both are places where being the
server, not a control plane over one, is the whole difference:

* **dmarc policy per domain** — `p=none` while you are learning to read reports, then
  `quarantine`, then `reject`. the record is generated from the domain's config, so
  tightening it is one command, not a support ticket.
* **mta-sts and tls-rpt** — a `_mta-sts` txt record with a policy id, the policy file text
  generated for whatever terminates https, and `_smtp._tls` so downgrade attempts get
  reported somewhere.
* **a scoped dns write api** — unchanged, and still the thing that stops an agent from
  repointing the mx record at three in the morning.
* **a distribution alias** — one address, several inboxes, one copy per mailbox, the same
  thread. agentmail's model is one address to one inbox; the taxonomy here says an alias
  is an address, and an address can mean more than one mailbox.

## what i would do next, in order

1. imap or jmap. it is the only real gap, because it is the one thing a vendor gives you
   that cannot be closed by adding an endpoint.
2. inbox-scoped api keys, and address changes that keep the old address as an alias.
3. mailing lists: subscribe, unsubscribe, broadcast. it is the obvious verb after "send"
   for anything satchel-shaped.
4. a rules table for automatic labelling. "smart labels" is ml; most of the value is
   `from matches x → label y`, and that is a table, not a model.
