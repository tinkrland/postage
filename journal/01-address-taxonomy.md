# 01 — six objects, not one inbox with flags

the first thing every agent-email product does is collapse the problem into "an inbox".
it is a reasonable first move: an inbox is the thing that receives mail, so make it the
unit and bolt behaviour on as flags. alias support becomes `alias: true`. forwarding
becomes a field. a catch-all becomes a per-domain setting. a temp address becomes an inbox
with a `delete_after` column.

that model holds until you need to answer a question like "can I turn this address off
without the agent losing its history?" and the honest answer is a column.

postage splits the object. six things, because they differ in five ways that matter:

| | owner | storage | can send | revocation | expiry |
| --- | --- | --- | --- | --- | --- |
| inbox | one agent | its own | yes | delete (loses history) | none |
| alias | the inbox | shared | no | delete | with the inbox |
| relay | the inbox, but public | none | no | switch off, history intact | none |
| masked | a person | none | replies | switch off | none |
| temp | nobody | its own | no | expiry or delete | yes |
| catch-all | the domain | n/a | n/a | turn off | none |

## what the split buys

**a relay that can be revoked.** the whole point of a relay is that you hand it out and
later take it back. if a relay is an alias, revoking it means either deleting an address
the inbox might still be receiving on, or leaving it live. here `postage address status
hello@agents.example off` disables the relay, and mail to it is dropped with a reason in
the trace while the inbox keeps its own address, its threads and its send rights.

**a masked address that cannot become a mailbox.** masking exists to protect a person's
real address from a vendor. if a mask is modelled as an inbox, it acquires storage,
threads and a send right it was never supposed to have, and the destination becomes a
second-class field. a mask here forwards to its destination and keeps `reply_via` so the
reply leaves through the mask. it never receives into postage storage.

**a temp that can be promoted.** the useful thing about a disposable address is that
sometimes it turns out not to be disposable: the signup you made with it matters after
all. `postage temp promote` converts the temp into a real inbox *and moves its messages
and threads with it*, because throwing away the history to gain persistence would make
the promotion pointless.

**a catch-all that is not an address.** a catch-all is a policy: "mail that matched
nothing goes here". it has no local part, no owner and no history of its own. modelled as
an address, it needs a fake local part and it sorts into the same list as real mailboxes.
here it lives in its own table, with a scope, and `postage route` shows it winning only
after every exact address has been tried.

**forward rules that cannot cause acceptance.** forwarding is where matched mail is
copied, so it runs after resolution. a domain with a forward rule and no catch-all still
rejects unknown addresses, which is the behaviour you want: forwarding should not widen
what the domain accepts.

## the invariants are in one place

`src/addresses.py` holds the `KINDS` table and one constructor per kind. the constructors
are where the refusals live:

- an alias needs a parent, and the parent must be an inbox, not a relay or another alias
- an alias inherits its inbox's mail domain, so `research@` cannot silently land on a
  different domain than `ava@`
- a relay needs a parent inbox for the same reason
- a masked address needs a real destination and never gets a parent
- a temp always has an expiry, capped at seven days
- one true inbox per agent; a second call is an error, not a second mailbox
- an address string is unique across kinds, so a name cannot mean two things at once

`postage kinds` prints the same table from the same source, so the documentation cannot
drift away from the code without the command disagreeing with it.
