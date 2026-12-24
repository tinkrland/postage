# the forward-out path, and why it is not the product

before postage had a mail server, the only way to give an agent an address without paying
per inbox was a chain of borrowed parts: registrar catch-all forwarding into somebody's
personal gmail, plus gmail's "send mail as" over smtp so replies looked professional.

it worked. it is also not what postage is, and it is kept only as `forward_out` for domains
we do not host mail for.

## why it is not the product

* **there is no mailbox here.** no threads, no trust score, no code extraction, no temps.
  the message lives in somebody else's inbox and postage never sees it.
* **forwarding breaks spf alignment.** the envelope sender is rewritten on the way, so the
  original sender's spf no longer matches and dmarc fails for anything strict. you inherit
  somebody else's spam score.
* **the reply identity is borrowed.** sending as your domain through a personal mailbox
  means the personal account's reputation, rate limits (roughly 500 recipients a day) and
  terms apply. one complaint and the whole path stops.
* **the address taxonomy collapses.** an alias, a relay and a catch-all are all "forward to
  the same inbox", so revoking one is indistinguishable from revoking another.

## the one fact that used to matter

google announced it would remove "send mail as" for third-party addresses in january 2027,
which would have killed the outbound half of this path. on **16 december 2026 it reversed
that**: send-as stays, on web and mobile. what still ends in january 2027 is gmailify and
pop fetching ("check mail from other accounts").

the second half matters more than it looks. it means the inbound half of any borrowed-inbox
setup cannot rely on gmail pulling mail over pop. it has to be pushed — forwarding, or an
api insert — which is another reason the borrowed path is fragile and the owned one is not.

## what the recipe says when you ask for it

`GET /v1/domain-api/domains/{id}/provisioning/forward_out?target=you@gmail.com` returns the
records and the limits in the same payload, including "no true inboxes" and "breaks spf
alignment". if you take that path, you should be taking it with your eyes open, not because
the marketing page did not mention it.

## if you have a parked domain today

attach it, run `byo_ns`, paste five records, and you have a real inbox on it in ten
minutes with no registrar catch-all and no borrowed smtp. that is the migration this
journal entry exists to point at.
