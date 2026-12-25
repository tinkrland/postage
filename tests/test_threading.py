"""threading: a conversation is the unit an agent reads, not a message.

the cases that matter, in the order a real exchange hits them:

  root arrives, reply arrives naming the root, reply-to-the-reply arrives carrying only
  a References chain, an unrelated message arrives, and the agent answers from inside
  the thread. every one of those has to land in the same place or the agent loses the
  context it is supposed to be reasoning about.
"""
from __future__ import annotations

import pytest

from src import addresses as addr, domains as dom, recipes, sending
from src.config import ensure_tenant
from src.db import connect


@pytest.fixture()
def mailbox(monkeypatch):
    conn = connect(":memory:")
    tenant_id = ensure_tenant(conn)["tenant_id"]
    domain = dom.add_domain(conn, tenant_id, name="satchelpost.dev")
    recipes.apply(conn, tenant_id, domain, "selfhosted")
    inbox = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ava",
                              agent_ref="satchel:ava-01")
    return {"conn": conn, "tenant_id": tenant_id, "inbox": inbox}


def inbound(mailbox, *, message_id, subject, in_reply_to=None, refs=(), sender="dana@example.com"):
    headers = [f"From: {sender}", "To: ava@agents.satchelpost.dev",
               f"Subject: {subject}", f"Message-ID: {message_id}"]
    if in_reply_to:
        headers.append(f"In-Reply-To: {in_reply_to}")
    if refs:
        headers.append(f"References: {' '.join(refs)}")
    raw = "\r\n".join(headers) + "\r\n\r\nbody of " + subject + "\r\n"
    result = sending.ingest(mailbox["conn"], mailbox["tenant_id"], {"raw": raw},
                            provider="smtp", recipients=["ava@agents.satchelpost.dev"])
    stored = result["results"][0]
    assert stored["stored"], stored
    return stored


def test_a_reply_joins_the_thread_and_so_does_a_reply_to_the_reply(mailbox):
    root = inbound(mailbox, message_id="<root@example.com>", subject="pricing")
    first = inbound(mailbox, message_id="<reply1@example.com>", subject="Re: pricing",
                    in_reply_to="<root@example.com>", refs=["<root@example.com>"])
    second = inbound(mailbox, message_id="<reply2@example.com>", subject="Re: pricing",
                     in_reply_to="<reply1@example.com>",
                     refs=["<root@example.com>", "<reply1@example.com>"])

    assert root["thread_id"] == first["thread_id"] == second["thread_id"]

    view = sending.thread(mailbox["conn"], mailbox["tenant_id"], root["thread_id"])
    assert view["thread"]["message_count"] == 3
    assert [m["subject"] for m in view["messages"]] == ["pricing", "Re: pricing", "Re: pricing"]


def test_only_the_references_chain_is_enough_to_find_the_thread(mailbox):
    """some clients drop In-Reply-To and keep References. that still has to work."""
    root = inbound(mailbox, message_id="<root@example.com>", subject="invoice")
    orphan = inbound(mailbox, message_id="<orphan@example.com>", subject="Re: invoice",
                     refs=["<root@example.com>"])
    assert orphan["thread_id"] == root["thread_id"]


def test_an_unrelated_message_starts_its_own_thread(mailbox):
    first = inbound(mailbox, message_id="<a@example.com>", subject="one thing")
    other = inbound(mailbox, message_id="<b@example.com>", subject="another thing")
    assert first["thread_id"] != other["thread_id"]

    listed = sending.threads(mailbox["conn"], mailbox["tenant_id"])
    assert len(listed) == 2
    assert {t["subject"] for t in listed} == {"one thing", "another thing"}


def test_an_agent_reply_lands_in_the_thread_it_answers(mailbox):
    """the regression that mattered: outbound used to be stored with thread_id NULL,
    so every answer an agent sent started a conversation of its own."""
    root = inbound(mailbox, message_id="<root@example.com>", subject="can you ship it")

    result = sending.send(
        mailbox["conn"], mailbox["tenant_id"],
        sender="ava@agents.satchelpost.dev", to=["dana@example.com"],
        subject="Re: can you ship it", text="yes, tomorrow",
        in_reply_to="<root@example.com>", references=["<root@example.com>"],
        requires_review=True)          # no delivery: this test is about storage

    view = sending.thread(mailbox["conn"], mailbox["tenant_id"], root["thread_id"])
    assert [m["direction"] for m in view["messages"]] == ["inbound", "outbound"]
    assert result["send_job"]["status"] == "review"

    row = mailbox["conn"].execute(
        "SELECT thread_id, message_id, in_reply_to, refs FROM messages"
        " WHERE direction = 'outbound'").fetchone()
    assert row["thread_id"] == root["thread_id"]
    assert row["message_id"].startswith("<") and row["message_id"].endswith(">")
    assert "<root@example.com>" in row["refs"]


def test_an_outbound_message_with_no_ancestry_still_gets_a_thread(mailbox):
    sending.send(mailbox["conn"], mailbox["tenant_id"],
                 sender="ava@agents.satchelpost.dev", to=["newperson@example.com"],
                 subject="hello", text="first contact", requires_review=True)
    row = mailbox["conn"].execute(
        "SELECT thread_id FROM messages WHERE direction = 'outbound'").fetchone()
    assert row["thread_id"], "an outbound message must never be homeless"
    listed = sending.threads(mailbox["conn"], mailbox["tenant_id"])
    assert any(t["id"] == row["thread_id"] for t in listed)


def test_threads_are_scoped_to_the_address_they_belong_to(mailbox):
    inbound(mailbox, message_id="<root@example.com>", subject="for ava")
    conn, tenant_id = mailbox["conn"], mailbox["tenant_id"]
    other = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev", local_part="ops",
                              agent_ref="satchel:ops-01")
    assert sending.threads(conn, tenant_id, address_id=mailbox["inbox"].id)
    assert sending.threads(conn, tenant_id, address_id=other.id) == []
