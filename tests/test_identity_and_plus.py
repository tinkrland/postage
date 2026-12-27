"""one inbox, many addresses; one credential, one identity.

the two rules this file exists to pin down:

  base+tag@domain is the same mailbox as base@domain, and the tag survives as a label,
  because "which signup was this" is the only reason to hand out a plus address.

  a password proves which inbox you are, not which address you may speak as. an alias
  receives and does not send; an inbox sends as itself, and as anything else only when it
  was granted that explicitly.
"""
from __future__ import annotations

import asyncio
import smtplib
import threading

import pytest

from src import addresses as addr, domains as dom, dnsauth, recipes, routing, sending, smtpd_in, tls
from src.config import ensure_tenant
from src.db import connect


def submission_client(stack):
    client = smtplib.SMTP("127.0.0.1", stack["submission"], timeout=10)
    client.ehlo("agent.local")
    client.starttls(context=tls.client_context())
    client.ehlo("agent.local")
    return client


@pytest.fixture()
def stack(monkeypatch, tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    tls.generate("mx.postage.email", cert_path=cert, key_path=key, force=True)
    monkeypatch.setenv("POSTAGE_TLS_CERT", str(cert))
    monkeypatch.setenv("POSTAGE_TLS_KEY", str(key))

    conn = connect(":memory:")
    tenant_id = ensure_tenant(conn)["tenant_id"]
    domain = dom.add_domain(conn, tenant_id, name="satchelpost.dev")
    dom.mark_registered(conn, domain["id"], nameservers=list(dnsauth.NS_NAMES))
    recipes.apply(conn, tenant_id, domain, "selfhosted")

    ava = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev",
                            local_part="ava", agent_ref="satchel:ava-01")
    sam = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev",
                            local_part="sam", agent_ref="satchel:sam-01")
    alias = addr.add_alias(conn, tenant_id, inbox_id=ava.id, local_part="research")
    cred = addr.issue_password(conn, tenant_id, ava.id, label="e2e")
    sam_cred = addr.issue_password(conn, tenant_id, sam.id, label="e2e")

    loop = asyncio.new_event_loop()
    ready = threading.Event()
    ports: dict = {}
    servers = []

    async def boot():
        servers.append(await smtpd_in.serve(conn, tenant_id, mode="inbound", port=0))
        servers.append(await smtpd_in.serve(conn, tenant_id, mode="submission", port=0))
        ports["inbound"] = servers[0].sockets[0].getsockname()[1]
        ports["submission"] = servers[1].sockets[0].getsockname()[1]
        ready.set()

    def run():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(boot())
        loop.run_forever()

    threading.Thread(target=run, daemon=True).start()
    assert ready.wait(5), "servers did not start"

    # keep outbound mail off the internet
    monkeypatch.setattr(sending, "_deliver", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(dnsauth, "resolve_mx", lambda domain: [])

    yield {"conn": conn, "tenant": tenant_id, "ava": ava, "sam": sam, "alias": alias,
           "cred": cred, "sam_cred": sam_cred, "inbound": ports["inbound"],
           "submission": ports["submission"]}


def deliver(stack, rcpt: str, subject: str = "hi") -> None:
    with smtplib.SMTP("127.0.0.1", stack["inbound"], timeout=10) as client:
        client.sendmail("dana@example.com", [rcpt],
                        f"From: dana@example.com\r\nTo: {rcpt}\r\nSubject: {subject}\r\n"
                        f"Message-ID: <{subject}@example.com>\r\n\r\nbody\r\n")


def latest(stack) -> dict:
    row = stack["conn"].execute(
        "SELECT * FROM messages ORDER BY rowid DESC LIMIT 1").fetchone()
    return dict(row) if row else {}


# --------------------------------------------------------------------------- plus addressing

def test_a_plus_tag_lands_on_the_inbox_and_keeps_the_tag(stack):
    deliver(stack, "ava+signup42@agents.satchelpost.dev")
    row = latest(stack)
    assert row["address_id"] == stack["ava"].id
    assert "signup42" in row["labels"]
    assert row["subject"] == "hi"


def test_a_plus_tag_on_an_alias_lands_on_the_inbox_behind_it(stack):
    deliver(stack, "research+newsletter@agents.satchelpost.dev")
    row = latest(stack)
    assert row["address_id"] == stack["ava"].id, "alias mail is filed on the inbox"
    assert "newsletter" in row["labels"]


def test_the_resolver_says_what_it_did(stack):
    route = routing.resolve(stack["conn"], stack["tenant"],
                            "ava+invoice@agents.satchelpost.dev")
    assert route.action == "deliver"
    assert route.subaddress == "invoice"
    assert any("plus addressing" in line for line in route.trace)


def test_an_unknown_base_is_still_refused(stack):
    """a catch-all would take it, so this checks the precedence rather than the tag."""
    stack["conn"].execute("DELETE FROM catch_alls")
    stack["conn"].commit()
    route = routing.resolve(stack["conn"], stack["tenant"], "nobody+tag@agents.satchelpost.dev")
    assert route.action == "reject"
    assert any("also refused" in line for line in route.trace)


def test_a_plus_tag_does_not_create_an_address(stack):
    before = stack["conn"].execute("SELECT COUNT(*) FROM addresses").fetchone()[0]
    deliver(stack, "ava+one@agents.satchelpost.dev")
    after = stack["conn"].execute("SELECT COUNT(*) FROM addresses").fetchone()[0]
    assert before == after


# --------------------------------------------------------------------------- sending identity

def test_an_inbox_sends_as_itself(stack):
    with submission_client(stack) as client:
        client.login(stack["cred"]["username"], stack["cred"]["password"])
        client.sendmail("ava@agents.satchelpost.dev", ["sam@agents.satchelpost.dev"],
                        "From: ava@agents.satchelpost.dev\r\nTo: sam@agents.satchelpost.dev\r\n"
                        "Subject: mine\r\n\r\nhello\r\n")
    sent = stack["conn"].execute(
        "SELECT from_addr FROM messages WHERE direction = 'outbound'").fetchone()
    assert sent["from_addr"] == "ava@agents.satchelpost.dev"


def test_an_inbox_cannot_send_as_a_sibling(stack):
    """a password proves who you are, not who you may speak as."""
    with submission_client(stack) as client:
        client.login(stack["cred"]["username"], stack["cred"]["password"])
        with pytest.raises(smtplib.SMTPSenderRefused) as refused:
            client.sendmail("sam@agents.satchelpost.dev", ["dana@example.com"],
                            "Subject: forged\r\n\r\nnope\r\n")
    assert "not yours to send as" in str(refused.value)


def test_an_alias_cannot_send_until_it_is_granted(stack):
    with submission_client(stack) as client:
        client.login(stack["cred"]["username"], stack["cred"]["password"])
        with pytest.raises(smtplib.SMTPSenderRefused):
            client.sendmail("research@agents.satchelpost.dev", ["dana@example.com"],
                            "Subject: no\r\n\r\nnope\r\n")

    addr.grant_send_as(stack["conn"], stack["tenant"], stack["ava"].address,
                       stack["alias"].address)

    with submission_client(stack) as client:
        client.login(stack["cred"]["username"], stack["cred"]["password"])
        client.sendmail("research@agents.satchelpost.dev", ["dana@example.com"],
                        "Subject: granted\r\n\r\nnow it may\r\n")
    row = stack["conn"].execute(
        "SELECT from_addr FROM messages WHERE direction = 'outbound'").fetchone()
    assert row["from_addr"] == "research@agents.satchelpost.dev"


def test_an_inbox_sends_from_its_own_plus_address(stack):
    with submission_client(stack) as client:
        client.login(stack["cred"]["username"], stack["cred"]["password"])
        client.sendmail("ava+billing@agents.satchelpost.dev", ["dana@example.com"],
                        "Subject: tagged\r\n\r\nhello\r\n")
    row = stack["conn"].execute(
        "SELECT from_addr FROM messages WHERE direction = 'outbound'").fetchone()
    assert row["from_addr"] == "ava+billing@agents.satchelpost.dev"


def test_a_grant_cannot_name_a_sibling_inbox(stack):
    with pytest.raises(addr.AddressError):
        addr.grant_send_as(stack["conn"], stack["tenant"], stack["ava"].address,
                           stack["sam"].address)


# --------------------------------------------------------------------------- one credential each

def test_a_password_only_authenticates_its_own_inbox(stack):
    with submission_client(stack) as client:
        with pytest.raises(smtplib.SMTPAuthenticationError):
            client.login(stack["sam_cred"]["username"], stack["cred"]["password"])


def test_an_alias_has_no_password_to_issue(stack):
    with pytest.raises(addr.AddressError):
        addr.issue_password(stack["conn"], stack["tenant"], stack["alias"].id, label="x")


def test_send_as_list_is_empty_until_granted(stack):
    assert addr.send_as_list(stack["conn"], stack["tenant"], stack["ava"].address) == []
    addr.grant_send_as(stack["conn"], stack["tenant"], stack["ava"].address,
                       stack["alias"].address)
    listed = addr.send_as_list(stack["conn"], stack["tenant"], stack["ava"].address)
    assert [row["address"] for row in listed] == [stack["alias"].address]
    addr.revoke_send_as(stack["conn"], stack["tenant"], stack["ava"].address,
                        stack["alias"].address)
    assert addr.send_as_list(stack["conn"], stack["tenant"], stack["ava"].address) == []
