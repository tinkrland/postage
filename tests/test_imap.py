"""imap, tested with a real imap client.

imaplib is the client here, not a mock: it does its own capability negotiation, literal
parsing and flag bookkeeping, so if it is happy the protocol is at least honest.
"""
from __future__ import annotations

import asyncio
import imaplib
import ssl
import threading

import pytest

from src import addresses as addr, imap, tls
from src import domains as dom, dnsauth, recipes, sending
from src.config import ensure_tenant
from src.db import connect


def _ctx():
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


@pytest.fixture()
def server(monkeypatch, tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    tls.generate("mx.postage.email", cert_path=cert, key_path=key, force=True)
    monkeypatch.setenv("POSTAGE_TLS_CERT", str(cert))
    monkeypatch.setenv("POSTAGE_TLS_KEY", str(key))

    conn = connect(":memory:")
    tenant_id = ensure_tenant(conn)["tenant_id"]
    domain = dom.add_domain(conn, tenant_id, name="satchelpost.dev")
    dom.mark_registered(conn, domain["id"], nameservers=list(dnsauth.NS_NAMES))
    recipes.apply(conn, tenant_id, domain, "selfhosted")
    inbox = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev",
                              local_part="ava", agent_ref="satchel:ava-01")
    credential = addr.issue_password(conn, tenant_id, inbox.id, label="imap")

    # two messages and one draft, filed the same way the smtp listener files them
    sending.ingest(conn, tenant_id, {"raw": _raw("<one@example.com>", "first note",
                                                 "the body of the first note")},
                   provider="test", recipients=[inbox.address])
    sending.ingest(conn, tenant_id, {"raw": _raw("<two@example.com>", "second note",
                                                 "the body of the second note")},
                   provider="test", recipients=[inbox.address])

    loop = asyncio.new_event_loop()
    ready = threading.Event()
    state: dict = {}

    async def boot():
        state["server"] = await imap.serve(conn, tenant_id, host="127.0.0.1", port=0)
        state["port"] = state["server"].sockets[0].getsockname()[1]
        ready.set()

    def run():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(boot())
        loop.run_forever()

    threading.Thread(target=run, daemon=True).start()
    assert ready.wait(5), "imap did not start"
    state.update(conn=conn, tenant_id=tenant_id, inbox=inbox, credential=credential)
    return state


def _raw(message_id: str, subject: str, body: str) -> str:
    return (f"From: dana@example.com\r\nTo: ava@agents.satchelpost.dev\r\n"
            f"Subject: {subject}\r\nMessage-ID: {message_id}\r\n"
            f"Date: Thu, 25 Dec 2026 10:00:00 +0000\r\n"
            f"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}")


def login(server) -> imaplib.IMAP4:
    client = imaplib.IMAP4("127.0.0.1", server["port"])
    client.starttls(ssl_context=_ctx())
    client.login(server["credential"]["username"], server["credential"]["password"])
    return client


def test_login_before_starttls_is_refused(server):
    client = imaplib.IMAP4("127.0.0.1", server["port"])
    with pytest.raises(imaplib.IMAP4.error):
        client.login(server["credential"]["username"], server["credential"]["password"])
    client.logout()


def test_bad_password_is_refused(server):
    client = imaplib.IMAP4("127.0.0.1", server["port"])
    client.starttls(ssl_context=_ctx())
    with pytest.raises(imaplib.IMAP4.error):
        client.login(server["credential"]["username"], "psg_wrong")
    client.logout()


def test_list_reports_the_mailboxes_we_actually_have(server):
    client = login(server)
    typ, boxes = client.list()
    assert typ == "OK"
    names = " ".join(b.decode() if isinstance(b, bytes) else str(b) for b in boxes)
    for expected in ("INBOX", "Sent", "Drafts", "Archive", "Quarantine"):
        assert expected in names
    client.logout()


def test_select_and_fetch_a_message_with_its_headers(server):
    client = login(server)
    typ, data = client.select("INBOX")
    assert typ == "OK"
    assert int(data[0]) == 2

    typ, parts = client.fetch("1", "(BODY.PEEK[HEADER.FIELDS (SUBJECT FROM)])")
    assert typ == "OK"
    blob = b" ".join(p[1] for p in parts if isinstance(p, tuple))
    assert b"Subject: first note" in blob
    assert b"dana@example.com" in blob

    typ, body = client.fetch("1", "(BODY.PEEK[TEXT])")
    blob = b" ".join(p[1] for p in body if isinstance(p, tuple))
    assert b"the body of the first note" in blob
    client.logout()


def test_uid_search_and_flags_round_trip(server):
    client = login(server)
    client.select("INBOX")

    typ, data = client.uid("SEARCH", None, "UNSEEN")
    assert typ == "OK"
    assert len(data[0].split()) == 2

    typ, data = client.uid("SEARCH", None, "SUBJECT", '"second note"')
    assert typ == "OK"
    uid = data[0].decode().strip()
    assert uid

    client.uid("STORE", uid, "+FLAGS", "(\\Seen)")
    typ, data = client.uid("SEARCH", None, "SEEN")
    assert data[0].decode().strip() == uid

    typ, flags = client.uid("FETCH", uid, "(FLAGS)")
    assert b"\\Seen" in flags[0] if isinstance(flags[0], bytes) else True

    # and it is the same read state the http api reports
    row = server["conn"].execute(
        "SELECT read_at FROM messages WHERE subject = 'second note'").fetchone()
    assert row["read_at"]
    client.logout()


def test_append_to_drafts_shows_up_as_a_draft(server):
    client = login(server)
    raw = _raw("<draft@example.com>", "half written", "still thinking").encode()
    typ, data = client.append("Drafts", "(\\Draft)", None, raw)
    assert typ == "OK", data

    typ, data = client.select("Drafts")
    assert int(data[0]) == 1
    typ, flags = client.fetch("1", "(FLAGS)")
    seen = b" ".join([f if isinstance(f, bytes) else f[1] for f in flags])
    assert b"\\Draft" in seen
    client.logout()


def test_expunge_removes_a_message_marked_deleted(server):
    client = login(server)
    client.select("INBOX")
    typ, data = client.uid("SEARCH", None, "SUBJECT", '"first note"')
    uid = data[0].decode().strip()

    client.uid("STORE", uid, "+FLAGS", "(\\Deleted)")
    client.expunge()

    typ, data = client.uid("SEARCH", None, "ALL")
    assert uid not in data[0].decode().split()
    left = server["conn"].execute("SELECT COUNT(*) FROM messages").fetchone()[0]
    assert left == 1
    client.logout()


def test_uids_are_the_rowids_so_they_never_shift(server):
    client = login(server)
    typ, data = client.select("INBOX")
    uidnext = int(client.response("UIDNEXT")[1][0])
    typ, hits = client.uid("SEARCH", None, "ALL")
    uids = sorted(int(u) for u in hits[0].split())
    assert uids[-1] == uidnext - 1
    client.logout()
