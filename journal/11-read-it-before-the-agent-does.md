# read it before the agent does

three things a stranger can put in an inbox that a model should not meet raw: a link
that lies about where it goes, a file it cannot read, and prose addressed to the model
instead of the person. all three are handled on arrival, and none of them calls a model.

## the link

a tracking link is a claim wrapped in a lie. `google.com/url?q=...`, safelinks,
proofpoint, `l.facebook.com`, a shortener: the destination is in a parameter, and the
parameters beside it exist to identify the reader. so `links.analyze` unwraps the wrapper,
drops `utm_*`, `gclid`, `fbclid` and friends, and reports what is left plus the tracking
it carried.

**unwrapping is offline by default.** that is the whole design decision. following a
chain is one HTTP request that tells the sender the mail was opened, at a time of the
sender's choosing, from our address. a string operation cannot be a beacon, so the
default answer is "this is where it points", and `expand()` is opt-in for the caller who
has decided the beacon is acceptable. wheregoes does the same thing for a person at a
browser; here it has to be a function an agent can call on every message without
thinking about it.

what is not attempted: a shortener's target. `bit.ly/3abc` is reported as a shortener
with its clean url unchanged, because guessing would be inventing.

## the file

an agent cannot read a pdf by looking at it, and shipping every attachment to a model is
slow, costs money per message and is a privacy decision nobody made. so text comes out of
the file on the machine: `pdftotext` when it exists, a pdf text-operator reader when it
does not, office files unzipped and their text nodes taken, images through `tesseract`
when it is installed. same bytes, same text, every time, which is what makes it testable
and cheap enough to run on every message.

when a reader is missing the answer is a *reason*: `no_ocr` plus "tesseract is not
installed" is different from "no text found", and a caller can tell them apart. the text
is stored beside the attachment, so search reaches inside files without re-reading them.

## the message

two attacks, told apart by their evidence:

    injection is about the body   - instructions addressed to a model
    phishing  is about the claim  - a name, a domain and a link that disagree

injection is the same rule set as before (override phrases, fake role tags, invisible
characters). phishing needs the headers *and* the links: a display name claiming PayPal
over a domain that is not paypal.com, a reply-to that quietly leaves the sender's domain,
an anchor printing `chase.com` and pointing at `evil.example`, punycode, a bare ip, an
`@` in the url, a program in the envelope. every signal carries a sentence, because an
agent told "suspicious" without a reason cannot decide anything.

a hostile message is **held**: status `quarantined`, labels `ai:injection-risk` and
`phish`, and a person releases it. a program attached is held whatever the prose says.

## borrowed

agentboxd (Homingbox) does the injection half with model triage and holds the mail from
the agent; we do it with rules, which is weaker on novel phrasing and stronger on being
auditable, offline and free per message. wheregoes gave the shape of the link report.
mailcow and stalwart gave nothing here, because neither screens: they deliver.

## limits, stated

- rules miss paraphrases a model would catch. the score is evidence, not a verdict.
- no image ocr without tesseract installed, and no ocr of a scanned pdf without poppler.
- `expand()` follows HEAD only; a redirect that depends on a GET is reported as unreachable.
- we do not fetch link targets to read them, only to resolve where they point.
