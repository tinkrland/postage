# jmap, tier one: the door an agent would rather use

imap is the human door and it works, but it is a line protocol from 1986 with a state model
(uidvalidity, uidnext, flags as strings) that every client reimplements differently. jmap is
the same mail as json: one session document, batched method calls, opaque state strings for
sync, and push over an event stream. thunderbird ships jmap support, which means a real client
can open a postage inbox without a single imap quirk.

this is tier one: **read and sync**. writing, importing and submitting are tier two, and the
code says so out loud rather than failing strangely.

## what is here

    GET  /.well-known/jmap                     the session: capabilities, accounts, urls, state
    POST /jmap/api                             batched method calls
    GET  /jmap/download/{account}/{blob}/{name} body text or an attachment's bytes
    GET  /jmap/eventsource/                     SSE: a state event when the store moves

methods: `Mailbox/get`, `Mailbox/changes`, `Email/query`, `Email/get`, `Thread/get`,
`Email/changes`, `Identity/get`. `Email/set` and friends answer 400 with "tier one".

## three decisions

**an account is one inbox.** the account id is the address id, and the credential is the
per-inbox app password smtp and imap already use. no new credential model, and one inbox
cannot read another: asking for a different account id is a 404, not a permission check that
might be wrong.

**a mailbox is a view, not a table.** `inbox`, `sent`, `drafts`, `archive` are predicates over
the one messages table, and every label is a mailbox too. that is the difference that matters
against imap: a label does not need to be copied into, because it was never a place.

**state is "s<max rowid>"**, monotonic and cheap. it answers "has anything arrived since you
looked", which is what a client actually asks. so `/changes` returns everything created after
that point and empty updated/destroyed lists, and `canCalculateChanges` is false. saying that
plainly is better than pretending to a diff we do not keep.

## what is deliberately missing

- `Email/set` (flags, move, delete), `Email/import`, blob upload, `EmailSubmission/set`,
  `Mailbox/set`, `SearchSnippet`, `queryChanges`, websocket push, `VacationResponse`.
- updated/destroyed in `/changes`: we have no change log, only an arrival order.
- RFC conformance: this is a subset, and `features.md` says "read/sync subset", not "jmap".

## borrowed

the shape is rfc 8620/8621 as written; the state-string trick is what jmap's own examples do
with a monotonic counter, and stalwart's jmap implementation confirmed that a small server can
serve a useful subset without a full query engine.
