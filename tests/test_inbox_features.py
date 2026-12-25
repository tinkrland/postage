"""the inbox surface: what an agent does with mail once it has some.

parity with the vendor inbox APIs (agentmail, openmail) is the floor here, not the goal:
read state, labels, search, paging, drafts, attachments, metrics, an event cursor. the
parts a vendor cannot give you are at the bottom: a distribution alias that fans one
message onto several inboxes, and a zone that publishes dmarc policy, mta-sts and a dkim
key rotation that does not invalidate mail sent a minute ago.
"""
from __future__ import annotations

import json
from email.message import EmailMessage

import pytest

from src import addresses as addr, attachments, dnsauth, domains as dom, drafts, events
from src import recipes, routing, sending
from src.config import ensure_tenant
from src.db import connect


@pytest.fixture()
def mailbox():
    conn = connect(":memory:")
    tenant_id = ensure_tenant(conn)["tenant_id"]
    domain = dom.add_domain(conn, tenant_id, name="satchelpost.dev")
    recipes.apply(conn, tenant_id, domain, "selfhosted")
    ava = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ava",
                            agent_ref="satchel:ava-01")
    ops = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ops",
                            agent_ref="satchel:ops-01")
    return {"conn": conn, "tenant_id": tenant_id, "domain": domain, "ava": ava, "ops": ops}


def raw_message(subject="hello", sender="dana@example.com", message_id=None, extra=b"",
                attachment: tuple[str, bytes, str] | None = None) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "ava@agents.satchelpost.dev"
    msg["Subject"] = subject
    msg["Message-ID"] = message_id or f"<{subject.replace(' ', '-')}@example.com>"
    msg.set_content(f"body of {subject}\n")
    if attachment:
        name, data, content_type = attachment
        maintype, _, subtype = content_type.partition("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return msg.as_bytes() + extra


def deliver(mailbox, raw: bytes, recipients=("ava@agents.satchelpost.dev",)):
    return sending.ingest(mailbox["conn"], mailbox["tenant_id"],
                          {"raw": raw.decode("utf-8", "surrogateescape")},
                          provider="smtp", recipients=list(recipients))


# ------------------------------------------------------------------ reading the inbox


def test_search_unread_and_labels_filter_the_same_inbox(mailbox):
    deliver(mailbox, raw_message("invoice for march"))
    deliver(mailbox, raw_message("lunch on friday"))
    conn, tenant, ava = mailbox["conn"], mailbox["tenant_id"], mailbox["ava"]

    found = sending.messages(conn, tenant, address_id=ava.id, q="invoice")
    assert [m["subject"] for m in found["messages"]] == ["invoice for march"]

    assert sending.messages(conn, tenant, address_id=ava.id, unread=True)["count"] == 2

    target = found["messages"][0]["id"]
    sending.mark(conn, tenant, target, read=True, add_labels=["finance"])
    assert sending.messages(conn, tenant, address_id=ava.id, unread=True)["count"] == 1
    assert [m["id"] for m in sending.messages(conn, tenant, address_id=ava.id,
                                              label="finance")["messages"]] == [target]
    assert sending.labels(conn, tenant) == [{"label": "finance", "count": 1}]

    sending.mark(conn, tenant, target, archived=True)
    assert sending.messages(conn, tenant, address_id=ava.id)["count"] == 1
    assert sending.messages(conn, tenant, address_id=ava.id, archived=True)["count"] == 1


def test_paging_is_a_keyset_so_a_new_message_cannot_shift_the_page(mailbox):
    for index in range(5):
        deliver(mailbox, raw_message(f"note {index}"))
    conn, tenant, ava = mailbox["conn"], mailbox["tenant_id"], mailbox["ava"]

    first = sending.messages(conn, tenant, address_id=ava.id, limit=2)
    assert first["count"] == 2 and first["next_before"]
    second = sending.messages(conn, tenant, address_id=ava.id, limit=2,
                              before=first["next_before"])
    assert first["messages"][-1]["id"] != second["messages"][0]["id"]

    deliver(mailbox, raw_message("arrived mid page"))
    third = sending.messages(conn, tenant, address_id=ava.id, limit=2,
                             before=second["next_before"])
    seen = [m["subject"] for m in first["messages"] + second["messages"] + third["messages"]]
    assert "arrived mid page" not in seen, "a new message must not appear inside an old page"


def test_metrics_count_what_the_inbox_holds(mailbox):
    deliver(mailbox, raw_message("one"))
    deliver(mailbox, raw_message("two"))
    conn, tenant, ava = mailbox["conn"], mailbox["tenant_id"], mailbox["ava"]
    numbers = sending.metrics(conn, tenant, address_id=ava.id)
    assert numbers["received"] == 2
    assert numbers["unread"] == 2
    assert numbers["threads"] == 2
    assert numbers["sent"] == 0


# ------------------------------------------------------------------ attachments


def test_an_attachment_is_extracted_and_its_name_cannot_escape(mailbox):
    hostile = ("../../etc/passwd", b"root:x:0:0\n", "text/plain")
    result = deliver(mailbox, raw_message("with a file", attachment=hostile))
    message_id = result["results"][0]["message_id"]

    kept = attachments.for_message(mailbox["conn"], mailbox["tenant_id"], message_id)
    assert len(kept) == 1
    assert kept[0]["filename"] == "passwd", "the path is stripped, the label is kept"

    row, data = attachments.read(mailbox["conn"], mailbox["tenant_id"], kept[0]["id"])
    assert data == b"root:x:0:0\n"
    assert ".." not in row["path"] and row["path"].endswith(kept[0]["id"])


def test_an_attachment_that_is_too_large_is_refused_before_it_is_written(mailbox):
    big = b"x" * (attachments.MAX_ATTACHMENT + 1)
    with pytest.raises(attachments.AttachmentError):
        attachments.save(mailbox["conn"], mailbox["tenant_id"], filename="big.bin",
                         content_type="application/octet-stream", data=big)


def test_a_draft_carries_its_attachment_into_the_sent_message(mailbox):
    conn, tenant, ava = mailbox["conn"], mailbox["tenant_id"], mailbox["ava"]
    uploaded = attachments.save(conn, tenant, filename="quote.pdf",
                                content_type="application/pdf", data=b"%PDF-1.4 quote")

    draft = drafts.create(conn, tenant, address_id=ava.id, to=["dana@example.com"],
                          subject="your quote", text="attached",
                          attachment_ids=[uploaded["id"]])
    assert draft["attachments"][0]["filename"] == "quote.pdf"

    result = drafts.send(conn, tenant, draft["id"], requires_review=True)
    message_id = result["delivery"]["message_id"]
    sent = attachments.for_message(conn, tenant, message_id)
    assert [a["filename"] for a in sent] == ["quote.pdf"]
    assert drafts.get(conn, tenant, draft["id"])["status"] == "sent"


def test_a_draft_that_is_discarded_never_becomes_a_message(mailbox):
    conn, tenant, ava = mailbox["conn"], mailbox["tenant_id"], mailbox["ava"]
    draft = drafts.create(conn, tenant, address_id=ava.id, to=["dana@example.com"],
                          subject="never mind", text="ignore this")
    drafts.discard(conn, tenant, draft["id"])
    assert conn.execute("SELECT COUNT(*) AS n FROM send_jobs").fetchone()["n"] == 0
    with pytest.raises(drafts.DraftError):
        drafts.send(conn, tenant, draft["id"])


def test_a_draft_reply_joins_the_thread_it_answers(mailbox):
    conn, tenant, ava = mailbox["conn"], mailbox["tenant_id"], mailbox["ava"]
    root = deliver(mailbox, raw_message("can you ship it", message_id="<root@example.com>"))
    thread_id = root["results"][0]["thread_id"]

    draft = drafts.create(conn, tenant, address_id=ava.id, to=["dana@example.com"],
                          subject="Re: can you ship it", text="yes",
                          in_reply_to="<root@example.com>",
                          refs=["<root@example.com>"])
    drafts.send(conn, tenant, draft["id"], requires_review=True)
    view = sending.thread(conn, tenant, thread_id)
    assert [m["direction"] for m in view["messages"]] == ["inbound", "outbound"]


# ------------------------------------------------------------------ the event cursor


def test_an_agent_can_poll_events_from_a_cursor_and_never_miss_one(mailbox):
    conn, tenant, ava = mailbox["conn"], mailbox["tenant_id"], mailbox["ava"]
    deliver(mailbox, raw_message("first"))
    first_page = events.since(conn, tenant, after=0)
    assert [e["type"] for e in first_page["events"]] == ["message.received"]
    cursor = first_page["cursor"]

    deliver(mailbox, raw_message("second"))
    deliver(mailbox, raw_message("third"))
    next_page = events.since(conn, tenant, after=cursor)
    assert len(next_page["events"]) == 2
    assert next_page["cursor"] > cursor

    assert events.since(conn, tenant, after=next_page["cursor"])["events"] == []


def test_reading_a_message_is_an_event_too(mailbox):
    conn, tenant = mailbox["conn"], mailbox["tenant_id"]
    stored = deliver(mailbox, raw_message("read me"))["results"][0]["message_id"]
    sending.mark(conn, tenant, stored, read=True)
    kinds = [e["type"] for e in events.since(conn, tenant, after=0)["events"]]
    assert kinds == ["message.received", "message.read"]


# ------------------------------------------------------------------ beyond the vendors


def test_a_distribution_alias_files_one_message_on_every_inbox_it_names(mailbox):
    """the address taxonomy says a relay forwards outward. this is the inward version:
    one address, several mailboxes, each with its own copy and its own thread."""
    conn, tenant, ava, ops = (mailbox["conn"], mailbox["tenant_id"],
                              mailbox["ava"], mailbox["ops"])
    shared = addr.add_alias(conn, tenant, inbox_id=ava.id, local_part="team")
    addr.add_alias_target(conn, tenant, alias_id=shared.id, address_id=ops.id)

    route = routing.resolve(conn, tenant, "team@agents.satchelpost.dev")
    assert route.extra_inboxes == [ops.id]

    result = deliver(mailbox, raw_message("standup notes"),
                     recipients=["team@agents.satchelpost.dev"])
    copies = result["results"][0]["copies"]
    assert {c["address_id"] for c in copies} == {ava.id, ops.id}

    for inbox in (ava, ops):
        listed = sending.messages(conn, tenant, address_id=inbox.id)
        assert [m["subject"] for m in listed["messages"]] == ["standup notes"]


def test_an_alias_can_only_fan_out_to_an_inbox(mailbox):
    conn, tenant, ava = mailbox["conn"], mailbox["tenant_id"], mailbox["ava"]
    shared = addr.add_alias(conn, tenant, inbox_id=ava.id, local_part="team")
    masked = addr.create_masked(conn, tenant, destination="dana@example.com")
    with pytest.raises(addr.AddressError):
        addr.add_alias_target(conn, tenant, alias_id=shared.id, address_id=masked.id)


def test_inbox_settings_live_on_the_address_without_a_migration(mailbox):
    conn, tenant, ava = mailbox["conn"], mailbox["tenant_id"], mailbox["ava"]
    updated = addr.update_settings(conn, tenant, ava.id, {
        "display_name": "Ava at Satchel", "reply_to": "hello@satchelpost.dev",
        "metadata": {"agent": "ava-01", "tier": "beta"}})
    assert updated["config"]["display_name"] == "Ava at Satchel"
    assert updated["config"]["metadata"]["agent"] == "ava-01"

    cleared = addr.update_settings(conn, tenant, ava.id, {"display_name": None})
    assert "display_name" not in cleared["config"]


def test_the_zone_publishes_policy_not_just_records(mailbox):
    conn, tenant, domain = mailbox["conn"], mailbox["tenant_id"], mailbox["domain"]
    rows = {(r["name"], r["purpose"]): r["value"] for r in dnsauth.records(conn, domain["id"])}

    assert ("_mta-sts.satchelpost.dev", "mta-sts") in rows
    assert rows[("_smtp._tls.satchelpost.dev", "tls-rpt")].startswith("v=TLSRPTv1")
    assert "p=quarantine" in rows[("_dmarc.satchelpost.dev", "dmarc")]

    tightened = dnsauth.set_dmarc_policy(conn, domain, policy="reject")
    assert "p=reject" in tightened["record"]
    rows = {(r["name"], r["purpose"]): r["value"] for r in dnsauth.records(conn, domain["id"])}
    assert "p=reject" in rows[("_dmarc.satchelpost.dev", "dmarc")]

    policy = dnsauth.mta_sts_policy(domain)
    assert "mode: testing" in policy["policy"] and "mx: mx.postage.email" in policy["policy"]


def test_a_dkim_rotation_keeps_the_previous_selector_published(mailbox):
    """the old key must outlive the rotation, or mail queued before it stops verifying."""
    conn, tenant, domain = mailbox["conn"], mailbox["tenant_id"], mailbox["domain"]
    first = dnsauth.rotate_dkim(conn, domain)
    second = dnsauth.rotate_dkim(conn, domain)
    assert second["published"] == [second["selector"], first["selector"]]

    names = {r["name"] for r in dnsauth.records(conn, domain["id"]) if r["purpose"] == "dkim"}
    assert f"{first['selector']}._domainkey.satchelpost.dev" in names
    assert f"{second['selector']}._domainkey.satchelpost.dev" in names

    third = dnsauth.rotate_dkim(conn, domain)
    names = {r["name"] for r in dnsauth.records(conn, domain["id"]) if r["purpose"] == "dkim"}
    assert f"{first['selector']}._domainkey.satchelpost.dev" not in names, "oldest drops first"
    assert len(names) == dnsauth.DKIM_SELECTORS_KEPT
