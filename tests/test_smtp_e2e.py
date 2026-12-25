"""end to end over real sockets.

nothing here is mocked: our smtp listener accepts a message from a stranger, files it on
the inbox behind an alias, and our submission listener authenticates an agent and hands a
signed message to a remote mx — which in this test is a second smtp server we run, so the
dkim signature can be verified on the far side of the wire.
"""
from __future__ import annotations

import asyncio
import smtplib
import threading

import pytest

from src import addresses as addr, delivery, dnsauth, domains as dom, recipes, smtpd_in, tls
from src.config import ensure_tenant
from src.db import connect

# ports are picked by the os: a leaked listener from a failed run must not make the
# next run look like a product bug.


class FakeMX:
    """the far end: a minimal smtp server that keeps what it is handed."""

    def __init__(self):
        self.messages: list[dict] = []
        self.server = None
        self.port = None

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def _handle(self, reader, writer):
        async def send(line):
            writer.write((line + "\r\n").encode())
            await writer.drain()

        await send("220 fake-mx ready")
        envelope = {"mail_from": None, "rcpts": [], "raw": b""}
        while True:
            line = await reader.readline()
            if not line:
                return
            text = line.decode("utf-8", "surrogateescape").strip()
            verb = text.split(" ")[0].upper()
            if verb in ("EHLO", "HELO"):
                await send("250 fake-mx")
            elif verb == "MAIL":
                envelope["mail_from"] = text
                await send("250 ok")
            elif verb == "RCPT":
                envelope["rcpts"].append(text)
                await send("250 ok")
            elif verb == "DATA":
                await send("354 go")
                body = bytearray()
                while True:
                    chunk = await reader.readline()
                    if chunk in (b".\r\n", b".\n"):
                        break
                    body.extend(chunk)
                envelope["raw"] = bytes(body)
                self.messages.append(dict(envelope))
                await send("250 accepted")
            elif verb == "QUIT":
                await send("221 bye")
                return
            else:
                await send("250 ok")


def submission_client(stack):
    """an agent's connection: ehlo, upgrade, ehlo again, then credentials.

    the order is the point. a client that skips starttls cannot authenticate at all,
    which is exactly what `test_cleartext_auth_is_refused` asserts.
    """
    client = smtplib.SMTP("127.0.0.1", stack["submission"], timeout=10)
    client.ehlo("agent.local")
    client.starttls(context=tls.client_context())
    client.ehlo("agent.local")
    return client


@pytest.fixture()
def stack(monkeypatch, tmp_path):
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    tls.generate("mx.postage.email", cert_path=cert, key_path=key, force=True)
    monkeypatch.setenv("POSTAGE_TLS_CERT", str(cert))
    monkeypatch.setenv("POSTAGE_TLS_KEY", str(key))

    conn = connect(":memory:")
    boot = ensure_tenant(conn)
    tenant_id = boot["tenant_id"]

    domain = dom.add_domain(conn, tenant_id, name="satchelpost.dev")
    dom.mark_registered(conn, domain["id"], nameservers=list(dnsauth.NS_NAMES))
    recipes.apply(conn, tenant_id, domain, "selfhosted")

    inbox = addr.create_inbox(conn, tenant_id, domain="satchelpost.dev",
                              local_part="ava", agent_ref="satchel:ava-01")
    alias = addr.add_alias(conn, tenant_id, inbox_id=inbox.id, local_part="research")
    credential = addr.issue_password(conn, tenant_id, inbox.id, label="e2e")

    mx = FakeMX()
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    ports: dict = {}

    servers = []

    async def boot_servers():
        servers.append(await smtpd_in.serve(conn, tenant_id, mode="inbound", port=0))
        servers.append(await smtpd_in.serve(conn, tenant_id, mode="submission", port=0,
                                            tls_ctx=tls.server_context()))
        await mx.start()
        ports["inbound"] = servers[0].sockets[0].getsockname()[1]
        ports["submission"] = servers[1].sockets[0].getsockname()[1]
        ready.set()

    def run():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(boot_servers())
        loop.run_forever()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert ready.wait(5), "servers did not start"

    # outbound goes to the fake mx instead of the real internet
    monkeypatch.setattr(delivery, "SMARTHOST", f"127.0.0.1:{mx.port}")
    monkeypatch.setattr(delivery, "SMARTHOST_TLS", "none")
    monkeypatch.setattr(delivery, "SMARTHOST_USER", None)

    yield {"conn": conn, "tenant_id": tenant_id, "inbox": inbox, "alias": alias,
           "credential": credential, "mx": mx, "domain": domain,
           "inbound": ports["inbound"], "submission": ports["submission"]}

    def shutdown():
        for server in servers:
            server.close()
        if mx.server:
            mx.server.close()
        loop.stop()

    loop.call_soon_threadsafe(shutdown)


def test_stranger_can_write_to_an_alias_and_it_lands_on_the_inbox(stack):
    with smtplib.SMTP("127.0.0.1", stack["inbound"], timeout=10) as client:
        client.ehlo("mail.example")
        client.sendmail(
            "dana@example.com",
            [stack["alias"].address],
            "From: dana@example.com\r\nTo: research@agents.satchelpost.dev\r\n"
            "Subject: the brief\r\n\r\nthree findings attached\r\n".encode(),
        )

    conn = stack["conn"]
    row = conn.execute("SELECT * FROM messages WHERE direction = 'inbound'").fetchone()
    assert row is not None, "message was not stored"
    assert row["subject"] == "the brief"
    assert row["address_id"] == stack["inbox"].id, "alias mail must file on the inbox"
    assert row["via"] == "smtp"

    thread = conn.execute("SELECT * FROM threads").fetchone()
    assert thread["message_count"] == 1
    assert thread["counterparty"] == "dana@example.com"


def test_unknown_recipient_is_refused_at_rcpt_to(stack):
    with smtplib.SMTP("127.0.0.1", stack["inbound"], timeout=10) as client:
        client.ehlo("mail.example")
        client.mail("dana@example.com")
        code, response = client.rcpt("nobody@satchelpost.dev")
        assert code == 550
        assert b"does not exist" in response


def test_agent_sends_signed_mail_through_submission(stack):
    mx = stack["mx"]
    conn = stack["conn"]

    with submission_client(stack) as client:
        client.ehlo("agent.local")
        client.login(stack["credential"]["username"], stack["credential"]["password"])
        client.sendmail(
            stack["inbox"].address,
            ["dana@example.com"],
            f"From: {stack['inbox'].address}\r\nTo: dana@example.com\r\n"
            "Subject: weekly brief\r\n\r\nthe research is ready\r\n".encode(),
        )

    delivery.flush(conn, stack["tenant_id"])
    assert len(mx.messages) == 1, "the remote mx never received the message"
    delivered = mx.messages[0]
    assert stack["inbox"].address in delivered["mail_from"]

    raw = delivered["raw"]
    assert b"DKIM-Signature:" in raw, "outbound mail must be signed"

    key = dnsauth.active_key(conn, stack["domain"]["id"])
    from src import dkimauth
    verdict = dkimauth.verify(raw, key["public_pem"])
    assert verdict.ok, f"signature did not verify: {verdict.reason}"

    job = conn.execute("SELECT * FROM send_jobs").fetchone()
    assert job["status"] == "sent"
    queued = conn.execute("SELECT * FROM outbound_queue").fetchone()
    assert queued["status"] == "delivered"


def test_submission_refuses_an_unauthenticated_sender(stack):
    with submission_client(stack) as client:
        client.ehlo("agent.local")
        code, response = client.mail("ava@agents.satchelpost.dev")
        assert code == 530


def test_submission_refuses_a_bad_password(stack):
    with submission_client(stack) as client:
        client.ehlo("agent.local")
        with pytest.raises(smtplib.SMTPAuthenticationError):
            client.login(stack["credential"]["username"], "psg_wrong")


def test_an_alias_cannot_authenticate_or_send(stack):
    conn = stack["conn"]
    with pytest.raises(addr.AddressError):
        addr.issue_password(conn, stack["tenant_id"], stack["alias"].id)

    with submission_client(stack) as client:
        client.ehlo("agent.local")
        client.login(stack["credential"]["username"], stack["credential"]["password"])
        code, response = client.mail(stack["alias"].address)
        assert code == 550
        assert b"does not send" in response


def test_revoking_the_password_stops_authentication(stack):
    conn = stack["conn"]
    fresh = addr.issue_password(conn, stack["tenant_id"], stack["inbox"].id, label="temp")
    addr.revoke_password(conn, stack["tenant_id"], fresh["id"])

    with submission_client(stack) as client:
        client.ehlo("agent.local")
        with pytest.raises(smtplib.SMTPAuthenticationError):
            client.login(fresh["username"], fresh["password"])


def test_local_delivery_never_touches_the_network(stack):
    conn = stack["conn"]
    other = addr.create_inbox(conn, stack["tenant_id"], domain="satchelpost.dev",
                              local_part="ops", agent_ref="satchel:ops-01")
    with submission_client(stack) as client:
        client.ehlo("agent.local")
        client.login(stack["credential"]["username"], stack["credential"]["password"])
        client.sendmail(stack["inbox"].address, [other.address],
                        f"From: {stack['inbox'].address}\r\nTo: {other.address}\r\n"
                        "Subject: internal\r\n\r\nno wire\r\n".encode())

    delivery.flush(conn, stack["tenant_id"])
    assert len(stack["mx"].messages) == 0, "internal mail must not leave the host"
    row = conn.execute(
        "SELECT * FROM messages WHERE direction = 'inbound' AND subject = 'internal'").fetchone()
    assert row is not None
    assert row["via"] == "local"


# ------------------------------------------------------------------ tls on submission


def test_cleartext_auth_is_refused(stack):
    """no starttls, no credentials: 538, and the password never crosses the wire."""
    with smtplib.SMTP("127.0.0.1", stack["submission"], timeout=10) as client:
        client.ehlo("agent.local")
        assert not client.has_extn("auth"), "auth must not be advertised before tls"
        code, text = client.docmd("AUTH", "PLAIN " + __import__("base64").b64encode(
            b"\0user\0pass").decode())
        assert code == 538, (code, text)
        assert b"starttls" in text.lower()


def test_starttls_is_advertised_and_upgrades(stack):
    with smtplib.SMTP("127.0.0.1", stack["submission"], timeout=10) as client:
        client.ehlo("agent.local")
        assert client.has_extn("starttls")
        client.starttls(context=tls.client_context())
        client.ehlo("agent.local")
        assert client.has_extn("auth")
        client.login(stack["credential"]["username"], stack["credential"]["password"])
        assert client.noop()[0] == 250
