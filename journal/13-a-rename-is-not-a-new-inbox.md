# a rename is not a new inbox

the obvious implementation of "change the main address" is to create the new address and
copy everything over. it is also wrong, and every consequence shows up later:

* thread ids change, so a reply stops joining its conversation
* attachment paths move, so an old download link 404s
* app passwords are scoped to an address id, so every client has to be re-credentialed
* send-as grants and suppression history are attached to an id that no longer exists

so a rename here changes the string, not the identity. `addresses.rename` keeps the row,
updates `address` and `local_part`, and then takes the old spelling back as an alias
pointing at the same inbox. mail to either name lands in the same mailbox, in the same
threads, under the same password.

the ordering matters: the old string is freed by the update *before* the alias takes it,
and both happen in one transaction, so a failure cannot leave an inbox addressless. the
alias is a real alias: receive-only, no password, visible in `address list`.

one limit, stated: a rename stays on the same domain. moving an inbox to another domain
is a new inbox, because the DKIM key, the MX and the history all belong to the old one.

agentmail does this the same way ("change the main address; the old one becomes an alias"),
which is why the row in `features.md` moved from **no** to yes.
