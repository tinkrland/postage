# 09 · the door for a human

for eight rounds the honest answer to "can I read my mail" was no. the api is fine for an
agent and useless for a person with a laptop, and that is the one thing renting an inbox
gives you that you cannot get by adding an endpoint. so: imap.

## the subset, and why a subset

imap4rev1 is 60 pages, most of it about things nobody uses. the useful question is not
what the rfc allows but what a real client does when you point it at a server, and the
answer is short: it logs in, it lists, it selects, it fetches, it searches, it sets a
flag, it appends a draft. that is the whole surface here.

```
CAPABILITY  NOOP  LOGOUT  STARTTLS  LOGIN  AUTHENTICATE PLAIN
LIST  STATUS  SELECT  EXAMINE  FETCH  UID FETCH  STORE  UID STORE
SEARCH  UID SEARCH  APPEND  EXPUNGE  CLOSE  CHECK
```

what is deliberately missing: `COPY` and `MOVE` (there are no folders to move between),
`CONDSTORE`/`QRESYNC` (a client that wants deltas can use `UID SEARCH` and be right),
`IDLE` (the webhook exists and is better than a socket that has to stay open), and
subfolders.

## the mapping is the interesting part

our store is not a maildir and never will be, so imap is a translation:

| imap | postage |
|---|---|
| `INBOX` | inbound mail that is not archived or quarantined |
| `Sent` | direction = outbound |
| `Drafts` | the drafts table, not the messages table |
| `Archive` / `Quarantine` | archived = 1 / status = quarantined |
| any label | its own folder, no migration needed |
| `\Seen` | `read_at` is not null |
| `\Flagged`, `\Deleted` | labels, which is why `EXPUNGE` is a delete of labelled rows |
| `\Draft` | the row lives in the drafts table |
| `UID` | the message rowid |

the uid choice is the one that matters for clients. `UIDVALIDITY` is a lie in most small
servers because they renumber; here a uid is a rowid, so it only ever goes up, it is
stable across restarts, and `UIDNEXT - 1` is always the newest message. the test asserts
exactly that, because it is the property clients cache against.

## three things the client caught that the unit tests would not

1. **the continuation.** a client does not send a literal until the server says `+ go
   ahead`. the first version read the bytes immediately and hung forever. imaplib sat
   there waiting for a continuation that never came, which is exactly what thunderbird
   would have done.
2. **`UID` is a prefix, not a command.** `UID SEARCH ALL` was being routed to the fetch
   handler, so search silently returned nothing. the dispatch now looks at the second
   token.
3. **headers split on CRLF.** `BODY[HEADER.FIELDS (SUBJECT)]` returned the entire message
   because the split was on `\n\n` and real mail uses `\r\n\r\n`. a fetch that returns
   too much looks like success until you read it.

none of those were visible from the api. the lesson is that a protocol is only
implemented when something that speaks it is happy, so the tests use imaplib, not a mock.

## what this does not solve

jmap. it is the protocol an agent would rather speak (json, no line-oriented parser, real
push), and it is still missing. imap is the human door; jmap is the agent door that the
http api currently holds shut with a poll.
