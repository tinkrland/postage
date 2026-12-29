"""a rename moves the string, not the mailbox.

the row keeps its id, so threads, passwords, send-as grants and stored attachments all
survive; the old spelling becomes an alias pointing at the same inbox.
"""
from __future__ import annotations

import pytest

from src import addresses, config, domains, routing, sending
from src.db import connect


@pytest.fixture()
def box():
    conn = connect(":memory:")
    tenant = config.ensure_tenant(conn)["tenant_id"]
    domain = domains.add_domain(conn, tenant, name="example.dev")
    inbox = addresses.create_inbox(conn, tenant, domain="example.dev", local_part="ava",
                                   domain_id=domain["id"], agent_ref="a:1", subdomain="")
    yield conn, tenant, inbox
    conn.close()


def deliver(conn, tenant, to: str, subject: str = "hi"):
    raw = (f"From: dana@example.com\r\nTo: {to}\r\nSubject: {subject}\r\n"
           f"Message-ID: <{subject}@example.com>\r\n\r\nbody\r\n")
    return sending.ingest(conn, tenant, {"raw": raw}, provider="smtp", recipients=[to])


def test_the_old_address_becomes_an_alias_and_history_stays(box):
    conn, tenant, inbox = box
    deliver(conn, tenant, inbox.address, "before")

    result = addresses.rename(conn, tenant, inbox.address, local_part="ada")
    assert result["inbox"] == "ada@example.dev"
    assert result["old_address_is_now"]["kind"] == "alias"

    row = conn.execute("SELECT * FROM messages").fetchone()
    assert row["address_id"] == inbox.id, "the mailbox kept its identity"
    assert conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 1


def test_mail_to_the_old_address_still_lands_in_the_same_inbox(box):
    conn, tenant, inbox = box
    addresses.rename(conn, tenant, inbox.address, local_part="ada")
    route = routing.resolve(conn, tenant, "ava@example.dev")
    assert route.action == "deliver"
    assert route.deliver_to == inbox.id
    deliver(conn, tenant, "ava@example.dev", "after")
    assert conn.execute("SELECT address_id FROM messages").fetchone()["address_id"] == inbox.id


def test_the_new_address_delivers_too(box):
    conn, tenant, inbox = box
    addresses.rename(conn, tenant, inbox.address, local_part="ada")
    deliver(conn, tenant, "ada@example.dev", "new")
    assert conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 1


def test_a_password_survives_a_rename(box):
    conn, tenant, inbox = box
    cred = addresses.issue_password(conn, tenant, inbox.id, label="t")
    addresses.rename(conn, tenant, inbox.address, local_part="ada")
    assert addresses.check_password(conn, tenant, "ada@example.dev", cred["password"])
    assert not addresses.check_password(conn, tenant, "ava@example.dev", cred["password"]), \
        "the alias has no password of its own"


def test_a_taken_address_is_refused(box):
    conn, tenant, inbox = box
    addresses.create_inbox(conn, tenant, domain="example.dev", local_part="sam",
                           agent_ref="a:2", subdomain="")
    with pytest.raises(addresses.AddressError):
        addresses.rename(conn, tenant, inbox.address, local_part="sam")


def test_only_an_inbox_is_renamed(box):
    conn, tenant, inbox = box
    alias = addresses.add_alias(conn, tenant, inbox_id=inbox.id, local_part="research")
    with pytest.raises(addresses.AddressError):
        addresses.rename(conn, tenant, alias.address, local_part="notes")


def test_a_rename_cannot_leave_the_domain(box):
    conn, tenant, inbox = box
    domains.add_domain(conn, tenant, name="other.dev")
    with pytest.raises(addresses.AddressError):
        addresses.rename(conn, tenant, inbox.address, new_address="ada@other.dev")
