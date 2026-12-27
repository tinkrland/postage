# the address is the fact

a bounce is easy to treat as a property of a message: this one failed, move on. that is
wrong in the way that costs the most. a 5xx is a statement about the *mailbox*: it does
not exist, or it does not accept mail from us. writing to it again does not test the
mailbox, it tests how the receiving host feels about us, and hosts keep score.

so the list is per address, not per message, and it is checked in one place:
`_commit_outbound`, before a message is built. the caller gets `recipient_suppressed`
with the addresses, and over smtp that is a 550 at DATA rather than a 4xx, because a
retry cannot fix it. over http it is 422 with the same code, so a caller can branch on
it instead of reading english.

three things write to the list:

    a 5xx at delivery      hard_bounce   delivery._finish, when the code says permanent
    an ARF report          complaint     ingest, from the address the report names
    a person               manual        postage suppression add

and one rule keeps it honest: the strongest reason wins. a complaint outranks a bounce,
and a later bounce cannot downgrade a complaint, because the next thing you would do
with a downgraded entry is write to someone who already told you to stop.

releasing is a decision, not a timeout: `postage suppression rm <address>`. nothing
expires on its own, because an expiry that fires while nobody is looking is a message
sent to a dead mailbox at 3am.
