# what we took from the servers that came before

the instruction was not to reinvent the wheel, so here is the wheel, and what is
different about our spokes.

## plus addressing: postfix called it recipient_delimiter

postfix has had `recipient_delimiter = +` since the 1990s. mail to `user+tag@domain` is
delivered to `user`'s mailbox, and postfix **strips** the tag before delivery; the tag
survives only if you route it into a folder or a sieve rule yourself. exchange calls the
same thing plus addressing and says it plainly: dynamic, disposable *recipient* addresses,
not sender addresses.

we keep the tag. `ava+signup42@domain` lands on ava's inbox and the message carries
`signup42` as a label, because the entire reason an agent hands out a plus address is to
learn later which signup leaked or which thread it belonged to. dropping it at the door
would mean the feature exists and the information does not.

one consequence worth stating: a plus tag never creates an address. `addresses` has the
same row count before and after, and there is a test that says so. if you want a real
identity with its own lifecycle, that is an alias or a temp mailbox, not a tag.

## stalwart: subaddressing is a first-class idea

stalwart lists "plus-addressing, sub-addressing, catch-all and mailing-list expansion"
next to aliases, and keeps the subaddress rather than discarding it. that is the design we
followed, including the precedence: exact address, then catch-all, and the tag is applied
on top of whichever matched. stalwart also lets the alias mechanism be disabled per
account; we get the same effect by simply not creating aliases.

## mailcow: an alias cannot log in, and sending-as is an acl

two rules from mailcow's sender/receiver model, both of which we now enforce:

1. **an alias has no password.** mailcow does not let you authenticate as an alias, and
   neither do we: `issue_password` refuses anything that is not an inbox, and
   `postage smtp-setup research@...` exits with "receive-only by design".
2. **sending as something else is a grant, not a right.** mailcow has "allow to send as"
   (a sender acl). we have `send_as`, granted with `postage send-as add ava@ research@`,
   and an alias with no grant is refused at `MAIL FROM` with the exact command that would
   fix it.

the part we tightened: mailcow's default lets a mailbox send as itself, and this codebase
was doing something worse than that. it checked only that the envelope sender was *an*
address we host, so any authenticated inbox in the tenant could put a sibling's address in
`MAIL FROM`. the rule now is that a password proves who you are, not who you may speak as,
and there is a test that authenticates as ava and tries to send as sam.

## maddy: local rewrites are a file

maddy does aliases with a plain `aliases` file and local rewrites, which is right for one
person and wrong for many tenants. we keep addresses in the store because every alias has
a tenant, a lifecycle and a delivery history, and because the same table is what the dns
and api surfaces read. that is the one place we did not simplify.

## the shape that came out of it

```
receive:   base+tag@  -> base@  -> inbox          (tag becomes a label)
           alias+tag@ -> alias -> inbox behind it (tag becomes a label)
send:      AUTH as inbox, MAIL FROM the inbox, or an address it was granted
           AUTH as an alias is impossible: there is no password to authenticate with
```

smtp is per inbox, and receiving is per address. they are different resources with
different rules, which is why `postage smtp-setup ava@...` prints a credential and
`postage smtp-setup research@...` refuses to.
