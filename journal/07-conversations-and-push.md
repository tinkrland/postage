# conversations and push

two things were wrong with the first version of this service, and they were both about
what an agent actually holds in its hands.

## a message is not a conversation

the store had `thread_id` on every message and filled it in for inbound mail only when the
new message named its parent in `In-Reply-To`. two consequences, both silent:

* **an agent's own reply started a new thread.** outbound was inserted with
  `thread_id = NULL`, so the answer to a question sat in a different conversation from the
  question. an agent reading its inbox saw two unrelated messages and no way to tell they
  were one exchange.
* **a reply to a reply was orphaned.** clients are inconsistent. some send only
  `In-Reply-To`; some send only `References`; some send `References` with the parent
  missing. a single-hop lookup handles the first case and loses the other two.

the fix is one function, `resolve_thread`, and one rule: walk `In-Reply-To` first, then the
`References` chain **backwards**, and take the first id we have seen. nearest ancestor wins,
which is what a human means by "this thread". anything that matches nothing starts a thread
of its own, and every message, inbound or outbound, gets one.

`References` is stored now (`messages.refs`) rather than only parsed. a chain is the only
record of how a conversation got here, and re-deriving it later means re-reading raw mime
that may have been pruned.

## polling is a tax

an agent that wants mail has three options: hold an smtp connection open (nobody does),
poll an api every n seconds (wasteful, and the latency is the poll interval), or be told.
being told is a webhook, and a webhook is only useful if the receiver can trust it.

so three decisions, each with a cost we accepted:

**the payload is frozen when the event happens.** a retry tomorrow sends the message as it
arrived today. the alternative, re-reading the row at delivery time, means a redelivery
could describe a different world than the one that triggered it, and an agent has no way to
know which it is looking at.

**the signature covers the exact bytes.** `X-Postage-Signature: sha256=<hex>` is
hmac-sha256 over the body with a per-endpoint secret we generate. verify before parse. this
is the same contract stripe and github use because it is the only one that survives a
proxy that re-serialises json.

**http is refused off loopback.** a webhook body is somebody's mail. the one exception is
`POSTAGE_WEBHOOK_ALLOW_HTTP` for a private network, and it exists because a test suite and
a vpc are legitimate, not because plaintext is fine.

retries back off 2, 4, 8, 16, 32 minutes and stop after six attempts, which is roughly an
hour of patience: long enough to survive a deploy, short enough that a receiver that is
broken is obvious before the day is out. a disabled endpoint's queued deliveries go
straight to `dead` instead of being attempted, because retrying into a deliberately closed
door is how queues become noise.

## the thing that surprised me on the vm

an agent replying to a local address makes the thread grow by two, not one: the sender
keeps its outbound copy and the recipient's inbox gets its own inbound copy of the same
message, in the same thread. that is correct (both mailboxes should hold the exchange) and
it looks wrong the first time you count messages. the assertion in `deploy/luxor_deploy.py`
now says so out loud: one thread, one outbound, one local inbound.

## what this changes about the api

`postage queue drain` is now the single cron line: it flushes outbound mail and then the
webhook queue, because an agent waiting on a webhook does not care whether a message left
here or arrived here, only that the queue behind it moved.

and the read side is `GET /v1/mail-api/threads` plus `GET /v1/mail-api/threads/{id}`, not
"messages, newest first, figure it out". a thread carries `message_count` and
`last_message_at` because those are the two numbers a list needs, and the messages inside
come back in the order they happened.
