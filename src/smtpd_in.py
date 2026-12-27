"""smtp: the server itself.

two listeners, one process, because they are two different jobs:

  25  inbound. anyone may talk to us. recipients are checked against routing before we
      accept a byte of body, so an address that does not resolve is refused at RCPT TO
      rather than silently swallowed. dkim and spf are checked on arrival and the
      result is stored next to the message.
 587  submission. nothing happens before AUTH. the envelope sender must be an address
      we actually host for this tenant and one that is allowed to send, which is what
      stops an agent from forging a sibling's identity.

STARTTLS on both listeners when a certificate exists. on 25 it is opportunistic, which is
what every large sender does. on 587 it is mandatory before AUTH: a password typed into an
unencrypted submission port is a password sent in the clear, so the answer there is 538,
not a warning in the docs.
"""
from __future__ import annotations

import asyncio
import base64
import os
import sqlite3

from . import dnsauth, routing, sending, suppression, tls
from .addresses import check_password, find as find_address, may_send_as
from .db import now

MAX_SIZE = 25 * 1024 * 1024
HOSTNAME = dnsauth.MAIL_HOST
ALLOW_CLEARTEXT_AUTH = os.environ.get("POSTAGE_ALLOW_CLEARTEXT_AUTH") == "1"


class SMTPError(Exception):
    def __init__(self, code: int, text: str):
        super().__init__(text)
        self.code = code
        self.text = text


class Session:
    def __init__(self, conn: sqlite3.Connection, tenant_id: str, mode: str,
                 reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                 *, check_auth_dns: bool = False, tls_ctx=None):
        self.conn = conn
        self.tenant_id = tenant_id
        self.mode = mode                  # inbound | submission
        self.reader = reader
        self.writer = writer
        self.helo: str | None = None
        self.mail_from: str | None = None
        self.rcpts: list[str] = []
        self.authed: dict | None = None
        self.check_auth_dns = check_auth_dns
        self.tls_ctx = tls_ctx
        self.secured = False

    # ------------------------------------------------------------------ io
    async def send(self, line: str) -> None:
        self.writer.write((line + "\r\n").encode())
        await self.writer.drain()

    async def readline(self) -> str:
        raw = await self.reader.readline()
        if not raw:
            raise ConnectionResetError
        return raw.decode("utf-8", "surrogateescape").rstrip("\r\n")

    # ------------------------------------------------------------------ loop
    async def run(self) -> None:
        await self.send(f"220 {HOSTNAME} postage smtp ready")
        while True:
            try:
                line = await self.readline()
            except (ConnectionResetError, asyncio.IncompleteReadError):
                return
            verb, _, rest = line.partition(" ")
            verb = verb.upper()
            try:
                if verb in ("EHLO", "HELO"):
                    await self.on_helo(verb, rest)
                elif verb == "STARTTLS":
                    await self.on_starttls()
                elif verb == "AUTH":
                    await self.on_auth(rest)
                elif verb == "MAIL":
                    await self.on_mail(rest)
                elif verb == "RCPT":
                    await self.on_rcpt(rest)
                elif verb == "DATA":
                    await self.on_data()
                elif verb == "RSET":
                    self.mail_from, self.rcpts = None, []
                    await self.send("250 2.0.0 reset")
                elif verb == "NOOP":
                    await self.send("250 2.0.0 ok")
                elif verb == "QUIT":
                    await self.send("221 2.0.0 bye")
                    return
                elif verb == "VRFY":
                    await self.send("252 2.5.2 cannot verify")
                else:
                    await self.send("502 5.5.2 command not implemented")
            except SMTPError as exc:
                await self.send(f"{exc.code} {exc.text}")
            except Exception as exc:                      # never kill the listener
                await self.send(f"451 4.3.0 {type(exc).__name__}")

    # ------------------------------------------------------------------ verbs
    async def on_helo(self, verb: str, rest: str) -> None:
        self.helo = rest.strip() or None
        if verb == "HELO":
            await self.send(f"250 {HOSTNAME}")
            return
        lines = [f"250-{HOSTNAME}", "250-PIPELINING", f"250-SIZE {MAX_SIZE}", "250-8BITMIME"]
        if self.tls_ctx is not None and not self.secured:
            lines.append("250-STARTTLS")
        if self.mode == "submission" and (self.secured or ALLOW_CLEARTEXT_AUTH):
            lines.append("250-AUTH PLAIN LOGIN")
        lines.append("250 SMTPUTF8")
        for line in lines:
            await self.send(line)

    async def on_starttls(self) -> None:
        if self.tls_ctx is None:
            raise SMTPError(502, "5.5.1 tls not configured on this server")
        if self.secured:
            raise SMTPError(503, "5.5.1 already encrypted")
        await self.send("220 2.0.0 ready to start tls")
        try:
            await self.writer.start_tls(self.tls_ctx)
        except Exception:
            raise ConnectionResetError("tls handshake failed")
        # rfc 3207: the session is new after the upgrade, so identity is forgotten
        self.secured = True
        self.helo = None
        self.authed = None

    async def on_auth(self, rest: str) -> None:
        if self.mode != "submission":
            raise SMTPError(503, "5.5.1 auth not offered here")
        if not self.secured and not ALLOW_CLEARTEXT_AUTH:
            raise SMTPError(538, "5.7.11 starttls is required before authenticating")
        parts = rest.split()
        if not parts:
            raise SMTPError(501, "5.5.4 auth needs a mechanism")
        mechanism = parts[0].upper()
        if mechanism == "PLAIN":
            blob = parts[1] if len(parts) > 1 else await self._challenge("")
            try:
                _, user, password = base64.b64decode(blob).decode().split("\x00")
            except Exception:
                raise SMTPError(501, "5.5.4 malformed plain response")
        elif mechanism == "LOGIN":
            user_b64 = await self._challenge(base64.b64encode(b"Username:").decode())
            password_b64 = await self._challenge(base64.b64encode(b"Password:").decode())
            try:
                user = base64.b64decode(user_b64).decode()
                password = base64.b64decode(password_b64).decode()
            except Exception:
                raise SMTPError(501, "5.5.4 malformed login response")
        else:
            raise SMTPError(504, "5.5.4 unsupported mechanism")

        row = check_password(self.conn, self.tenant_id, user, password)
        if not row:
            await asyncio.sleep(0.4)          # a little friction on failure
            raise SMTPError(535, "5.7.8 authentication failed")
        self.authed = row
        await self.send("235 2.7.0 authenticated")

    async def _challenge(self, prompt: str) -> str:
        await self.send(f"334 {prompt}")
        return (await self.readline()).strip()

    async def on_mail(self, rest: str) -> None:
        if self.mode == "submission" and not self.authed:
            raise SMTPError(530, "5.7.0 authenticate first")
        sender = _address_from(rest)
        if sender is None:
            raise SMTPError(501, "5.1.7 malformed sender")
        if self.mode == "submission":
            # base+tag@ sends as base@, the same way it receives as base@
            identity = sender
            local, _, domain = identity.partition("@")
            if "+" in local and domain:
                identity = f"{local.partition('+')[0]}@{domain}"

            address = find_address(self.conn, self.tenant_id, identity)
            if not address:
                raise SMTPError(550, f"5.7.1 {identity} is not yours to send from")
            if address.status != "active":
                raise SMTPError(550, f"5.7.1 {identity} is {address.status}")

            # a password proves who you are, not who you may speak as. without this check
            # any inbox in the tenant could put a sibling's address in MAIL FROM.
            granted = may_send_as(self.conn, self.tenant_id,
                                  self.authed["address_id"], address.id)

            if address.kind in ("inbox", "masked"):
                if not granted:
                    raise SMTPError(
                        550, f"5.7.1 {identity} is not yours to send as; "
                             f"authenticated as {self.authed['address']}")
            elif not granted:
                # an alias is receive-only until somebody says otherwise, out loud
                raise SMTPError(
                    550, f"5.7.1 an {address.kind} does not send; "
                         f"grant it with `postage send-as add {self.authed['address']} "
                         f"{identity}`")
        self.mail_from = sender
        self.rcpts = []
        await self.send("250 2.1.0 sender ok")

    async def on_rcpt(self, rest: str) -> None:
        if self.mail_from is None:
            raise SMTPError(503, "5.5.1 need MAIL first")
        rcpt = _address_from(rest)
        if rcpt is None:
            raise SMTPError(501, "5.1.3 malformed recipient")
        if self.mode == "inbound":
            route = routing.resolve(self.conn, self.tenant_id, rcpt)
            if route.action == "reject":
                raise SMTPError(550, f"5.1.1 {rcpt} does not exist here")
        self.rcpts.append(rcpt)
        await self.send("250 2.1.5 recipient ok")

    async def on_data(self) -> None:
        if not self.rcpts:
            raise SMTPError(503, "5.5.1 no recipients")
        await self.send("354 end with <CRLF>.<CRLF>")
        body = bytearray()
        while True:
            line = await self.reader.readline()
            if not line:
                raise ConnectionResetError
            if line in (b".\r\n", b".\n"):
                break
            if line.startswith(b".."):
                line = line[1:]
            body.extend(line)
            if len(body) > MAX_SIZE:
                raise SMTPError(552, "5.3.4 message too large")

        raw = bytes(body)
        if self.mode == "inbound":
            result = sending.ingest(
                self.conn, self.tenant_id,
                {"raw": raw.decode("utf-8", "surrogateescape")},
                provider="smtp", recipients=self.rcpts, check_dkim=self.check_auth_dns,
            )
            stored = sum(1 for r in result["results"] if r.get("stored"))
            if not stored:
                raise SMTPError(554, "5.6.0 nothing accepted this message")
            await self.send(f"250 2.0.0 accepted {stored} of {len(self.rcpts)}")
        else:
            try:
                sending.send_raw(
                    self.conn, self.tenant_id,
                    sender=self.mail_from, recipients=self.rcpts,
                    raw=raw, source="smtp",
                )
            except suppression.SuppressedError as exc:
                # 5xx, not 4xx: retrying will never help, and the client should stop
                raise SMTPError(550, f"5.7.1 recipient_suppressed: "
                                     f"{', '.join(a['address'] for a in exc.addresses)}") from exc
            await self.send("250 2.0.0 queued")
        self.mail_from, self.rcpts = None, []


def _address_from(value: str) -> str | None:
    text = value.strip()
    upper = text.upper()
    if upper.startswith("FROM:") or upper.startswith("TO:"):
        text = text.split(":", 1)[1].strip()
    for marker in ("SIZE=", "BODY=", "AUTH="):
        if marker in text.upper():
            text = text.split(marker)[0].strip()
    if text.startswith("<") and ">" in text:
        text = text[1:text.index(">")]
    if "@" not in text:
        return None
    return text.lower()


async def serve(conn: sqlite3.Connection, tenant_id: str, *, mode: str = "inbound",
                host: str = "127.0.0.1", port: int | None = None,
                check_auth_dns: bool = False, tls_ctx=None) -> asyncio.AbstractServer:
    port = port if port is not None else (25 if mode == "inbound" else 587)
    if tls_ctx is None and tls.available():
        tls_ctx = tls.server_context()

    async def handle(reader, writer):
        session = Session(conn, tenant_id, mode, reader, writer,
                          check_auth_dns=check_auth_dns, tls_ctx=tls_ctx)
        try:
            await session.run()
        finally:
            try:
                writer.close()
            except Exception:
                pass

    return await asyncio.start_server(handle, host, port)
