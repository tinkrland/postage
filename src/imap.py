"""imap: the door a mail client knocks on.

everything else here is an http api, which is fine for an agent and useless for the
human who wants to check their own inbox in thunderbird. this is imap4rev1, deliberately
a subset: the commands a real client uses to read and triage, and nothing about folders
we do not have.

the mapping is the interesting part, because our store is not a maildir:

  INBOX       inbound mail that was not archived or quarantined
  Sent        outbound mail
  Drafts      the drafts table
  Archive     archived, whatever the direction
  Quarantine  what the trust score would not let through
  <label>     any label, as its own folder

UID is the message rowid. it is monotonic, stable across reconnects, and never reused,
which is exactly what UIDVALIDITY promises and what clients cache against.

flags are not a separate column either: \\Seen is read_at, \\Flagged and \\Deleted are
labels, \\Draft is membership in the drafts table. one source of truth, two views.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
import sqlite3
import time

from . import drafts as draftstore, mime, sending, tls
from .addresses import check_password
from .db import now

CAPABILITIES = "IMAP4rev1 AUTH=PLAIN STARTTLS"
SPECIAL_USE = {
    "INBOX": "\\Inbox",
    "Sent": "\\Sent",
    "Drafts": "\\Drafts",
    "Archive": "\\Archive",
    "Quarantine": "\\Junk",
}


class IMAPError(Exception):
    def __init__(self, tag: str, text: str):
        super().__init__(text)
        self.tag = tag
        self.text = text


# --------------------------------------------------------------------------- mapping


def _labels(row) -> list[str]:
    try:
        return list(json.loads(row["labels"] or "[]"))
    except Exception:
        return []


def mailbox_sql(box: str) -> tuple[str, list]:
    """a mailbox is a where clause, not a directory."""
    box = (box or "INBOX").strip()
    if box.upper() == "INBOX":
        return ("direction = 'inbound' AND archived = 0 AND status = 'received'", [])
    if box.lower() == "sent":
        return ("direction = 'outbound'", [])
    if box.lower() == "archive":
        return ("archived = 1", [])
    if box.lower() == "quarantine":
        return ("status = 'quarantined'", [])
    return ("labels LIKE ?", [f'%"{box}"%'])


def folder_names(conn: sqlite3.Connection, tenant_id: str) -> list[str]:
    names = ["INBOX", "Sent", "Drafts", "Archive", "Quarantine"]
    rows = conn.execute("SELECT labels FROM messages WHERE tenant_id = ? AND labels != '[]'",
                        (tenant_id,)).fetchall()
    seen = set()
    for row in rows:
        for label in _labels(row):
            if label not in seen and label.lower() not in {n.lower() for n in names}:
                seen.add(label)
                names.append(label)
    return names


def _flags(row, draft: bool = False) -> list[str]:
    flags = []
    keys = row.keys()
    labels = [x.lower() for x in _labels(row)] if "labels" in keys else []
    if "read_at" in keys and row["read_at"]:
        flags.append("\\Seen")
    if "flagged" in labels:
        flags.append("\\Flagged")
    if "deleted" in labels:
        flags.append("\\Deleted")
    if draft:
        flags.append("\\Draft")
    return flags


def _uid(conn: sqlite3.Connection, tenant_id: str, address_id: str, box: str) -> list[dict]:
    """the mailbox, in sequence order, with the uid a client can cache."""
    if box.lower() == "drafts":
        rows = conn.execute(
            "SELECT rowid AS uid, * FROM drafts WHERE tenant_id = ? AND status = 'draft'"
            " ORDER BY rowid", (tenant_id,)).fetchall()
        return [{"uid": r["uid"], "row": r, "draft": True} for r in rows]

    where, params = mailbox_sql(box)
    rows = conn.execute(
        f"SELECT rowid AS uid, * FROM messages WHERE tenant_id = ? AND address_id = ?"
        f" AND {where} ORDER BY rowid", (tenant_id, address_id, *params)).fetchall()
    return [{"uid": r["uid"], "row": r, "draft": False} for r in rows]


# --------------------------------------------------------------------------- rendering


def _addr_list(value: str | None) -> str:
    """imap wants ((name adl mailbox host) ...), so 'ava@x.dev' becomes one tuple."""
    out = []
    for raw in (value or "").split(","):
        raw = raw.strip()
        if not raw:
            continue
        name, _, addr = raw.rpartition("<")
        if not addr:
            addr, name = name, ""
        addr = addr.strip(" >")
        mailbox, _, host = addr.partition("@")
        out.append(f'({" ".join([_q(name.strip().strip(chr(34))), "NIL", _q(mailbox), _q(host)])})')
    return "(" + "".join(out) + ")"


def _q(value: str | None) -> str:
    if value is None or value == "":
        return "NIL"
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _nstring(value: str | None) -> str:
    return _q(value) if value else "NIL"


def _internaldate(row) -> str:
    stamp = row["created_at"] or now()
    try:
        return time.strftime("%d-%b-%Y %H:%M:%S +0000",
                             time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))
    except Exception:
        return "01-Jan-1970 00:00:00 +0000"


def _raw_message(row, draft: bool = False) -> bytes:
    if not draft and row["raw"]:
        return row["raw"].encode("utf-8", "surrogateescape")
    if draft:
        text, _ = mime.build(sender=row["from_addr"], to=json.loads(row["to_addrs"] or "[]"),
                             cc=json.loads(row["cc_addrs"] or "[]"), subject=row["subject"] or "",
                             text=row["text"] or "", html=row["html"] or "",
                             message_id=row["message_id"], in_reply_to=row["in_reply_to"])
        return text.encode("utf-8", "surrogateescape")
    text, _ = mime.build(sender=row["from_addr"], to=json.loads(row["to_addrs"] or "[]"),
                         cc=json.loads(row["cc_addrs"] or "[]"), subject=row["subject"] or "",
                         text=row["text"] or "", html=row["html"] or "",
                         message_id=row["message_id"], in_reply_to=row["in_reply_to"])
    return text.encode("utf-8", "surrogateescape")


def _envelope(row, draft: bool = False) -> str:
    to = json.loads(row["to_addrs"] or "[]") if not draft else json.loads(row["to_addrs"] or "[]")
    cc = json.loads(row["cc_addrs"] or "[]")
    return ("(" + " ".join([
        _nstring(_internaldate(row)),
        _nstring(row["subject"]),
        _addr_list(row["from_addr"]),
        _addr_list(row["from_addr"]),
        _addr_list(row["from_addr"]),
        _addr_list(", ".join(to)),
        _addr_list(", ".join(cc)),
        "NIL",
        _nstring(row["in_reply_to"]),
        _nstring(row["message_id"]),
    ]) + ")")


def _header_fields(row, wanted: list[str], draft: bool = False) -> bytes:
    raw = _raw_message(row, draft)
    head = raw.split(b"\r\n\r\n", 1)[0] if b"\r\n\r\n" in raw else raw.split(b"\n\n", 1)[0]
    lines, keep, current = [], False, None
    for line in head.splitlines():
        if line[:1] in (b" ", b"\t") and current:
            if keep:
                lines.append(line)
            continue
        name = line.split(b":", 1)[0].decode("latin-1").strip().lower()
        current = name
        keep = (not wanted) or name in wanted
        if keep:
            lines.append(line)
    return b"\r\n".join(lines) + b"\r\n\r\n"


# --------------------------------------------------------------------------- the session


class Session:
    def __init__(self, conn: sqlite3.Connection, tenant_id: str,
                 reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                 tls_ctx=None):
        self.conn = conn
        self.tenant_id = tenant_id
        self.reader = reader
        self.writer = writer
        self.tls_ctx = tls_ctx
        self.secured = False
        self.authed: dict | None = None
        self.mailbox = "INBOX"
        self.uidvalidity = int(time.time())

    async def send(self, line: str) -> None:
        self.writer.write((line + "\r\n").encode())
        await self.writer.drain()

    async def readline(self) -> str:
        line = await self.reader.readline()
        if not line:
            raise ConnectionError("client went away")
        return line.decode("utf-8", "surrogateescape").rstrip("\r\n")

    async def read_literal(self, count: int) -> bytes:
        data = await self.reader.readexactly(count)
        await self.readline()                       # the rest of the command line
        return data

    # ------------------------------------------------------------------ commands

    async def run(self) -> None:
        await self.send(f"* OK [CAPABILITY {CAPABILITIES}] postage ready")
        while True:
            try:
                line = await self.readline()
            except ConnectionError:
                return
            if not line:
                return
            parts = line.split(" ", 2)
            tag = parts[0]
            command = (parts[1] if len(parts) > 1 else "").upper()
            rest = parts[2] if len(parts) > 2 else ""
            try:
                keep = await self.dispatch(tag, command, rest)
            except IMAPError as exc:
                await self.send(f"{exc.tag} NO {exc.text}")
                continue
            except Exception as exc:                # a bug must not kill the connection
                await self.send(f"{tag} NO internal error: {type(exc).__name__}")
                continue
            if keep is False:
                return

    async def dispatch(self, tag: str, command: str, rest: str) -> bool | None:
        if command == "CAPABILITY":
            await self.send(f"* CAPABILITY {CAPABILITIES}")
            await self.send(f"{tag} OK capability")
        elif command == "NOOP":
            await self.send(f"{tag} OK nothing to do")
        elif command == "LOGOUT":
            await self.send("* BYE postage logging out")
            await self.send(f"{tag} OK logout")
            return False
        elif command == "STARTTLS":
            await self._starttls(tag)
        elif command == "LOGIN":
            await self._login(tag, rest)
        elif command == "AUTHENTICATE":
            await self._authenticate(tag, rest)
        elif command in ("SELECT", "EXAMINE"):
            await self._select(tag, rest, readonly=(command == "EXAMINE"))
        elif command == "LIST":
            await self._list(tag, rest)
        elif command == "STATUS":
            await self._status(tag, rest)
        elif command == "UID":
            # UID is a prefix, not a command: uid fetch, uid store, uid search
            sub, _, tail = rest.partition(" ")
            sub = sub.upper()
            if sub == "FETCH":
                await self._fetch(tag, tail, uid=True)
            elif sub == "STORE":
                await self._store(tag, tail, uid=True)
            elif sub == "SEARCH":
                await self._search(tag, tail, uid=True)
            else:
                await self.send(f"{tag} BAD uid {sub or 'nothing'} is not a command here")
        elif command == "FETCH":
            await self._fetch(tag, rest, uid=False)
        elif command == "STORE":
            await self._store(tag, rest, uid=False)
        elif command == "SEARCH":
            await self._search(tag, rest, uid=False)
        elif command == "CLOSE":
            self.mailbox = None
            await self.send(f"{tag} OK closed")
        elif command == "EXPUNGE":
            await self._expunge(tag)
        elif command == "APPEND":
            await self._append(tag, rest)
        elif command == "CHECK":
            await self.send(f"{tag} OK checked")
        else:
            await self.send(f"{tag} BAD {command or 'nothing'} is not a command here")
        return None

    async def _starttls(self, tag: str) -> None:
        if not self.tls_ctx:
            raise IMAPError(tag, "no certificate configured")
        if self.secured:
            raise IMAPError(tag, "already secure")
        await self.send(f"{tag} OK begin tls")
        await self.writer.start_tls(self.tls_ctx)
        self.secured = True

    async def _login(self, tag: str, rest: str) -> None:
        if not self.secured and not tls.allow_cleartext_auth():
            raise IMAPError(tag, "starttls is required before logging in")
        user, _, password = rest.partition(" ")
        user = user.strip().strip('"')
        password = password.strip().strip('"')
        row = check_password(self.conn, self.tenant_id, user, password)
        if not row:
            await asyncio.sleep(0.3)
            raise IMAPError(tag, "authentication failed")
        self.authed = row
        await self.send(f"{tag} OK [CAPABILITY {CAPABILITIES}] logged in")

    async def _authenticate(self, tag: str, rest: str) -> None:
        if not self.secured and not tls.allow_cleartext_auth():
            raise IMAPError(tag, "starttls is required before authenticating")
        mechanism = rest.strip().split(" ")[0].upper()
        if mechanism != "PLAIN":
            raise IMAPError(tag, "only PLAIN here")
        await self.send("+ ")
        blob = await self.readline()
        try:
            _, user, password = base64.b64decode(blob).decode().split("\x00")
        except Exception:
            raise IMAPError(tag, "malformed plain response")
        row = check_password(self.conn, self.tenant_id, user, password)
        if not row:
            await asyncio.sleep(0.3)
            raise IMAPError(tag, "authentication failed")
        self.authed = row
        await self.send(f"{tag} OK logged in")

    def _need_auth(self, tag: str) -> None:
        if not self.authed:
            raise IMAPError(tag, "log in first")

    def _address_id(self) -> str:
        return self.authed["address_id"]

    async def _select(self, tag: str, rest: str, readonly: bool = False) -> None:
        self._need_auth(tag)
        box = rest.strip().strip('"')
        entries = _uid(self.conn, self.tenant_id, self._address_id(), box)
        self.mailbox = box
        unseen = sum(1 for e in entries if not e["row"]["read_at"]) if not box.lower() == "drafts" else 0
        await self.send(f"* {len(entries)} EXISTS")
        await self.send(f"* {unseen} RECENT")
        await self.send('* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)')
        await self.send(f"* OK [UIDVALIDITY {self.uidvalidity}] uids are stable")
        await self.send(f"* OK [UIDNEXT {entries[-1]['uid'] + 1 if entries else 1}] next uid")
        await self.send(f"* OK [PERMANENTFLAGS (\\Seen \\Flagged \\Deleted)] flags you can set")
        await self.send(f"{tag} OK [{'READ-ONLY' if readonly else 'READ-WRITE'}] {box} selected")

    async def _list(self, tag: str, rest: str) -> None:
        self._need_auth(tag)
        for name in folder_names(self.conn, self.tenant_id):
            attrs = f'(\\HasNoChildren{(" " + SPECIAL_USE[name]) if name in SPECIAL_USE else ""})'
            await self.send(f'* LIST {attrs} "/" {_q(name)}')
        await self.send(f"{tag} OK list")

    async def _status(self, tag: str, rest: str) -> None:
        self._need_auth(tag)
        match = re.match(r'"?([^"\s]+)"?\s+\(([^)]*)\)', rest)
        if not match:
            raise IMAPError(tag, "status needs a mailbox and items")
        box, items = match.group(1), [i.upper() for i in match.group(2).split()]
        entries = _uid(self.conn, self.tenant_id, self._address_id(), box)
        unseen = sum(1 for e in entries if not e["row"]["read_at"])
        answers = []
        for item in items:
            if item == "MESSAGES":
                answers.append(f"MESSAGES {len(entries)}")
            elif item == "UNSEEN":
                answers.append(f"UNSEEN {unseen}")
            elif item == "UIDNEXT":
                answers.append(f"UIDNEXT {entries[-1]['uid'] + 1 if entries else 1}")
            elif item == "UIDVALIDITY":
                answers.append(f"UIDVALIDITY {self.uidvalidity}")
        await self.send(f"* STATUS {_q(box)} ({' '.join(answers)})")
        await self.send(f"{tag} OK status")

    async def _fetch(self, tag: str, rest: str, uid: bool) -> None:
        self._need_auth(tag)
        head, _, items = rest.partition(" ")
        items = items.strip()
        wanted_upper = items.upper()
        entries = _uid(self.conn, self.tenant_id, self._address_id(), self.mailbox or "INBOX")

        if uid:
            chosen = [e for e in entries if _in_uid_set(e["uid"], head)]
        else:
            chosen = [e for i, e in enumerate(entries, start=1) if _in_seq_set(i, head)]

        for index, entry in enumerate(entries, start=1):
            if entry not in chosen:
                continue
            row, draft = entry["row"], entry["draft"]
            seq = index
            pieces = [f"UID {entry['uid']}"]
            if "FLAGS" in wanted_upper or "BODY.PEEK" in wanted_upper or not wanted_upper:
                pieces.append("FLAGS (" + " ".join(_flags(row, draft)) + ")")
            if "RFC822.SIZE" in wanted_upper:
                pieces.append(f"RFC822.SIZE {len(_raw_message(row, draft))}")
            if "INTERNALDATE" in wanted_upper:
                pieces.append(f'INTERNALDATE "{_internaldate(row)}"')
            if "ENVELOPE" in wanted_upper:
                pieces.append("ENVELOPE " + _envelope(row, draft))

            for literal_item in _literal_items(items):
                body = self._body_for(literal_item, row, draft)
                pieces.append(f"{literal_item} {{{len(body)}}}")
                await self.send(f"* {seq} FETCH ({' '.join(pieces)}")
                self.writer.write(body + b")\r\n")
                await self.writer.drain()
                pieces = []

            if pieces:
                await self.send(f"* {seq} FETCH ({' '.join(pieces)})")

        await self.send(f"{tag} OK {'uid ' if uid else ''}fetch")

    def _body_for(self, item: str, row, draft: bool) -> bytes:
        upper = item.upper()
        if upper in ("RFC822", "BODY[]", "BODY.PEEK[]"):
            return _raw_message(row, draft)
        if upper in ("BODY[TEXT]", "BODY.PEEK[TEXT]"):
            raw = _raw_message(row, draft)
            for marker in (b"\r\n\r\n", b"\n\n"):
                if marker in raw:
                    return raw.split(marker, 1)[1]
            return b""
        if "HEADER.FIELDS" in upper:
            names = re.findall(r'"([^"]+)"', item)
            return _header_fields(row, [n.lower() for n in names], draft)
        if upper in ("BODY[HEADER]", "BODY.PEEK[HEADER]"):
            raw = _raw_message(row, draft)
            head = raw.split(b"\r\n\r\n", 1)[0] if b"\r\n\r\n" in raw else raw.split(b"\n\n", 1)[0]
            return head + b"\r\n\r\n"
        return _raw_message(row, draft)

    async def _store(self, tag: str, rest: str, uid: bool) -> None:
        self._need_auth(tag)
        match = re.match(r"(\S+)\s+([+-]?FLAGS(?:\.SILENT)?)\s+\(([^)]*)\)", rest, re.I)
        if not match:
            raise IMAPError(tag, "store needs a set, an action and flags")
        target, action, flag_text = match.groups()
        flags = [f.strip() for f in flag_text.split() if f.strip()]
        silent = ".SILENT" in action.upper()
        adding = not action.startswith("-")
        entries = _uid(self.conn, self.tenant_id, self._address_id(), self.mailbox or "INBOX")
        for entry in entries:
            if not _in_uid_set(entry["uid"], target):
                continue
            row = entry["row"]
            for flag in flags:
                self._apply_flag(row, flag, adding, entry["draft"])
            if not silent:
                fresh = self.conn.execute("SELECT * FROM messages WHERE rowid = ?",
                                          (entry["uid"],)).fetchone()
                await self.send(f"* {entry['uid']} FETCH (FLAGS ({' '.join(_flags(fresh or row))}))")
        self.conn.commit()
        await self.send(f"{tag} OK store")

    def _apply_flag(self, row, flag: str, adding: bool, draft: bool) -> None:
        name = flag.strip("\\").lower()
        if name == "seen":
            self.conn.execute("UPDATE messages SET read_at = ? WHERE rowid = ?",
                              (now() if adding else None, row["uid"] if "uid" in row.keys() else row["id"]))
            return
        if name in ("flagged", "deleted"):
            labels = [x for x in _labels(row)]
            if adding and name not in labels:
                labels.append(name)
            if not adding:
                labels = [x for x in labels if x != name]
            self.conn.execute("UPDATE messages SET labels = ? WHERE rowid = ?",
                              (json.dumps(labels), row["uid"]))

    async def _search(self, tag: str, rest: str, uid: bool) -> None:
        self._need_auth(tag)
        entries = _uid(self.conn, self.tenant_id, self._address_id(), self.mailbox or "INBOX")
        hits = []
        for entry in entries:
            if _matches(entry, rest):
                hits.append(entry["uid"] if uid else entries.index(entry) + 1)
        await self.send("* SEARCH " + " ".join(str(h) for h in hits))
        await self.send(f"{tag} OK search")

    async def _expunge(self, tag: str) -> None:
        self._need_auth(tag)
        entries = _uid(self.conn, self.tenant_id, self._address_id(), self.mailbox or "INBOX")
        removed = 0
        for entry in entries:
            if "deleted" in [x.lower() for x in _labels(entry["row"])]:
                self.conn.execute("DELETE FROM messages WHERE rowid = ?", (entry["uid"],))
                removed += 1
                await self.send(f"* {entry['uid']} EXPUNGE")
        self.conn.commit()
        await self.send(f"{tag} OK expunge removed {removed}")

    async def _append(self, tag: str, rest: str) -> None:
        self._need_auth(tag)
        match = re.match(r'"?([^"\s]+)"?\s+(\([^)]*\))\s+("[^"]*")?\s*\{(\d+)\}$', rest)
        if not match:
            raise IMAPError(tag, "append needs a mailbox, flags and a literal")
        box, _flags_text, _date, count = match.groups()
        # the client will not send a byte until we invite it to
        await self.send("+ ready for literal data")
        raw = (await self.read_literal(int(count))).decode("utf-8", "surrogateescape")
        parsed = mime.parse(raw)
        address = self.authed["address"]
        if box.lower() == "drafts":
            draft = draftstore.create(self.conn, self.tenant_id, address_id=self._address_id(),
                                      to=parsed["to"] or [], subject=parsed["subject"],
                                      text=parsed["text"], html=parsed["html"],
                                      in_reply_to=parsed["in_reply_to"])
            uid = self.conn.execute("SELECT rowid FROM drafts WHERE id = ?",
                                    (draft["id"],)).fetchone()[0]
            await self.send(f"{tag} OK [APPENDUID {self.uidvalidity} {uid}] appended")
            return
        result = sending.ingest(self.conn, self.tenant_id, {"raw": raw},
                                provider="imap", recipients=[address])
        await self.send(f"{tag} OK appended {result['stored']}")


# --------------------------------------------------------------------------- helpers


def _in_uid_set(uid: int, spec: str) -> bool:
    for chunk in (spec or "").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if ":" in chunk:
            low, _, high = chunk.partition(":")
            low = uid if low == "*" else int(low)
            high = uid if high == "*" else int(high)
            if min(low, high) <= uid <= max(low, high):
                return True
        elif chunk == "*" or chunk.isdigit() and int(chunk) == uid:
            return True
    return False


def _in_seq_set(seq: int, spec: str) -> bool:
    return _in_uid_set(seq, spec)


def _literal_items(items: str) -> list[str]:
    """BODY[...] and RFC822 are the only fetch items that carry bytes."""
    found = re.findall(r"(BODY(?:\.PEEK)?\[[^\]]*\]|RFC822)", items or "", re.I)
    return [f.upper().replace("BODY.PEEK", "BODY") for f in found]


def _matches(entry, criteria: str) -> bool:
    row = entry["row"]
    text = criteria or "ALL"
    tokens = re.findall(r'(\w+)(?:\s+"([^"]*)")?', text)
    ok = True
    for key, value in tokens:
        key = key.upper()
        if key == "ALL":
            continue
        if key == "UNSEEN":
            ok &= not row["read_at"]
        elif key == "SEEN":
            ok &= bool(row["read_at"])
        elif key == "FLAGGED":
            ok &= "flagged" in [x.lower() for x in _labels(row)]
        elif key == "DELETED":
            ok &= "deleted" in [x.lower() for x in _labels(row)]
        elif key == "SUBJECT":
            ok &= (value or "").lower() in (row["subject"] or "").lower()
        elif key == "FROM":
            ok &= (value or "").lower() in (row["from_addr"] or "").lower()
        elif key == "TO":
            ok &= (value or "").lower() in (row["to_addrs"] or "").lower()
        elif key == "SINCE":
            ok &= (row["created_at"] or "")[:10] >= _imap_date(value)
        elif key == "BEFORE":
            ok &= (row["created_at"] or "")[:10] < _imap_date(value)
        elif key == "UID":
            ok &= _in_uid_set(entry["uid"], value or "")
    return bool(ok)


def _imap_date(value: str | None) -> str:
    try:
        return time.strftime("%Y-%m-%d", time.strptime((value or "").strip('"'), "%d-%b-%Y"))
    except Exception:
        return "0000-00-00"


async def serve(conn: sqlite3.Connection, tenant_id: str, *, host: str = "0.0.0.0",
                port: int = 143, tls_ctx=None) -> asyncio.AbstractServer:
    ctx = tls_ctx or tls.server_context()

    async def handle(reader, writer):
        await Session(conn, tenant_id, reader, writer, ctx).run()

    return await asyncio.start_server(handle, host, port)
