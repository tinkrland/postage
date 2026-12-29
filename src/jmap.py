"""jmap, tier one: open an inbox and stay in sync.

rfc 8620 is the core and rfc 8621 is mail. this is the read half of both, deliberately:
a session resource, mailboxes, query, get, thread, download, and a state string that
moves when the store moves. writing and submission are tier two and are not pretended
to exist here.

two decisions worth stating, because they are where a subset becomes a lie:

  * an account is one inbox. the id is the address id, and the credential is the same
    per-inbox app password smtp and imap already use. nothing new to provision.
  * a mailbox is a view, not a table. "inbox", "sent", "drafts", "archive" are predicates
    over the one messages table, and every label is a mailbox too. so a label is not a
    folder you have to copy into, which is the thing imap makes painful.

state strings are "s<max rowid>": monotonic, cheap, and honest. they answer "has anything
arrived since you looked", not "what exactly changed", which is why /changes returns
created since that point and empty updated/destroyed lists.
"""
from __future__ import annotations

import base64
import json
import sqlite3

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from . import addresses as addr, attachments

CAPABILITIES = {
    "urn:ietf:params:jmap:core": {
        "maxSizeUpload": 25_000_000,
        "maxConcurrentUpload": 4,
        "maxSizeRequest": 5_000_000,
        "maxConcurrentRequests": 4,
        "maxCallsInRequest": 16,
        "maxObjectsInGet": 256,
        "maxObjectsInSet": 128,
        "collationAlgorithms": ["i;ascii-numeric", "i;ascii-casemap"],
    },
    "urn:ietf:params:jmap:mail": {
        "maxMailboxesPerEmail": 20,
        "maxMailboxDepth": 10,
        "maxSizeMailboxName": 200,
        "maxSizeAttachmentsPerEmail": 25_000_000,
        "emailQuerySortOptions": ["receivedAt", "sentAt", "from", "to", "subject", "size"],
        "mayCreateTopLevelMailbox": True,
    },
}

SYSTEM_MAILBOXES = (
    ("inbox", "Inbox", "inbox"),
    ("sent", "Sent", "sent"),
    ("drafts", "Drafts", "drafts"),
    ("archive", "Archive", "archive"),
)


# --------------------------------------------------------------------------- helpers


def _tenant(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT id AS tenant_id FROM tenants LIMIT 1").fetchone()
    return row["tenant_id"] if row else ""


def _basic_auth(request: Request) -> tuple[str, str] | None:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("basic "):
        return None
    try:
        raw = base64.b64decode(header[6:].strip()).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    username, _, password = raw.partition(":")
    return username.strip(), password


def _authenticate(conn: sqlite3.Connection, request: Request) -> dict:
    pair = _basic_auth(request)
    if not pair:
        raise HTTPException(401, "jmap needs http basic with an inbox address and an app password",
                            headers={"WWW-Authenticate": 'Basic realm="postage"'})
    username, password = pair
    tenant = _tenant(conn)
    found = addr.check_password(conn, tenant, username, password)
    if not found:
        raise HTTPException(401, "that address and password do not match",
                            headers={"WWW-Authenticate": 'Basic realm="postage"'})
    address = addr.get(conn, tenant, username)
    return {"tenant_id": tenant, "address": address}


def _state(conn: sqlite3.Connection, address_id: str) -> str:
    row = conn.execute("SELECT COALESCE(MAX(rowid), 0) AS m FROM messages WHERE address_id = ?",
                       (address_id,)).fetchone()
    return f"s{row['m']}"


def _mailboxes(conn: sqlite3.Connection, address_id: str) -> list[dict]:
    out = []
    for mailbox_id, name, role in SYSTEM_MAILBOXES:
        out.append({
            "id": mailbox_id, "name": name, "role": role, "parentId": None,
            "sortOrder": len(out), "totalEmails": _count(conn, address_id, mailbox_id),
            "unreadEmails": _count(conn, address_id, mailbox_id, unread=True),
            "totalThreads": _thread_count(conn, address_id, mailbox_id),
            "unreadThreads": _thread_count(conn, address_id, mailbox_id, unread=True),
            "myRights": {"mayReadItems": True, "mayAddItems": False, "mayRemoveItems": False,
                         "maySetSeen": True, "maySetKeywords": False, "mayCreateChild": False,
                         "mayRename": False, "mayDelete": False, "maySubmit": False},
            "isSubscribed": True,
        })
    for label in _labels(conn, address_id):
        out.append({
            "id": f"label:{label}", "name": label, "role": None, "parentId": None,
            "sortOrder": len(out), "totalEmails": _count(conn, address_id, f"label:{label}"),
            "unreadEmails": _count(conn, address_id, f"label:{label}", unread=True),
            "totalThreads": _thread_count(conn, address_id, f"label:{label}"),
            "unreadThreads": _thread_count(conn, address_id, f"label:{label}", unread=True),
            "myRights": {"mayReadItems": True, "mayAddItems": False, "mayRemoveItems": False,
                         "maySetSeen": True, "maySetKeywords": False, "mayCreateChild": False,
                         "mayRename": False, "mayDelete": False, "maySubmit": False},
            "isSubscribed": True,
        })
    return out


def _labels(conn: sqlite3.Connection, address_id: str) -> list[str]:
    seen: dict[str, None] = {}
    rows = conn.execute("SELECT labels FROM messages WHERE address_id = ?", (address_id,))
    for row in rows:
        try:
            for label in json.loads(row["labels"] or "[]"):
                if label and not str(label).startswith("$"):
                    seen.setdefault(str(label), None)
        except (ValueError, TypeError):
            continue
    return sorted(seen)


def _mailbox_filter(mailbox_id: str) -> tuple[str, list]:
    """a mailbox is a where clause, which is the whole trick."""
    if mailbox_id == "inbox":
        return (" m.direction = 'inbound' AND m.archived = 0 AND m.status != 'quarantined'", [])
    if mailbox_id == "sent":
        return (" m.direction = 'outbound'", [])
    if mailbox_id == "drafts":
        return (" m.status = 'draft'", [])
    if mailbox_id == "archive":
        return (" m.archived = 1", [])
    if mailbox_id.startswith("label:"):
        return (" EXISTS (SELECT 1 FROM json_each(m.labels) WHERE json_each.value = ?)", [mailbox_id[6:]])
    return (" 0", [])


def _count(conn, address_id: str, mailbox_id: str, unread: bool = False) -> int:
    clause, params = _mailbox_filter(mailbox_id)
    sql = f"SELECT COUNT(*) AS n FROM messages m WHERE m.address_id = ? AND {clause}"
    if unread:
        sql += " AND m.read_at IS NULL"
    return conn.execute(sql, (address_id, *params)).fetchone()["n"]


def _thread_count(conn, address_id: str, mailbox_id: str, unread: bool = False) -> int:
    clause, params = _mailbox_filter(mailbox_id)
    sql = f"SELECT COUNT(DISTINCT m.thread_id) AS n FROM messages m WHERE m.address_id = ? AND {clause}"
    if unread:
        sql += " AND m.read_at IS NULL"
    return conn.execute(sql, (address_id, *params)).fetchone()["n"]


def _email_ids(conn, address_id: str, mailbox_id: str = "inbox", *, unread=False,
               text: str | None = None, from_: str | None = None, subject: str | None = None,
               before: str | None = None, after: str | None = None,
               limit: int = 50) -> list[str]:
    clause, params = _mailbox_filter(mailbox_id)
    sql = f"SELECT m.id, m.rowid AS r FROM messages m WHERE m.address_id = ? AND {clause}"
    args: list = [address_id, *params]
    if unread:
        sql += " AND m.read_at IS NULL"
    if text:
        sql += " AND (m.subject LIKE ? OR m.text LIKE ? OR m.from_addr LIKE ?)"
        args += [f"%{text}%"] * 3
    if from_:
        sql += " AND m.from_addr LIKE ?"
        args.append(f"%{from_}%")
    if subject:
        sql += " AND m.subject LIKE ?"
        args.append(f"%{subject}%")
    if before:
        sql += " AND m.created_at < ?"
        args.append(before)
    if after:
        sql += " AND m.created_at > ?"
        args.append(after)
    sql += " ORDER BY m.rowid DESC LIMIT ?"
    args.append(max(1, min(limit, 256)))
    return [row["id"] for row in conn.execute(sql, args)]


def _address_list(value: str) -> list[dict]:
    """jmap wants [{name, email}], not the raw header."""
    out = []
    for piece in str(value or "").split(","):
        piece = piece.strip()
        if not piece:
            continue
        name, _, email = piece.partition("<")
        if email:
            out.append({"name": name.strip().strip('"') or None,
                        "email": email.rstrip(">").strip()})
        else:
            out.append({"name": None, "email": piece})
    return out


def _email(conn, row, address_id: str, want_body: bool = False) -> dict:
    labels = []
    try:
        labels = [str(l) for l in json.loads(row["labels"] or "[]") if l]
    except (ValueError, TypeError):
        pass
    mailbox_ids = ["inbox" if row["direction"] == "inbound" else "sent"]
    if row["archived"]:
        mailbox_ids = ["archive"]
    if row["status"] == "draft":
        mailbox_ids = ["drafts"]
    mailbox_ids += [f"label:{label}" for label in labels]

    keywords = {}
    if row["read_at"]:
        keywords["$seen"] = True
    if row["status"] == "quarantined":
        keywords["$phish"] = True

    attachments_meta = []
    try:
        for item in json.loads(row["attachments"] or "[]"):
            attachments_meta.append({
                "partId": item.get("id"), "blobId": item.get("id"),
                "size": item.get("size") or 0, "name": item.get("filename"),
                "type": item.get("content_type") or "application/octet-stream",
                "disposition": "attachment",
            })
    except (ValueError, TypeError):
        pass

    email = {
        "id": row["id"],
        "threadId": row["thread_id"],
        "mailboxIds": {mid: True for mid in mailbox_ids},
        "keywords": keywords,
        "size": len(row["raw"] or ""),
        "receivedAt": row["created_at"],
        "from": _address_list(row["from_addr"]),
        "to": _address_list(row["to_addrs"]),
        "cc": _address_list(row["cc_addrs"]),
        "subject": row["subject"] or "",
        "preview": (row["text"] or "")[:256].replace("\n", " ").strip(),
        "hasAttachment": bool(attachments_meta),
        "attachments": attachments_meta,
    }
    if want_body:
        email["bodyValues"] = {"text": {"value": row["text"] or "", "isEncodingProblem": False,
                                        "isTruncated": False}}
        email["textBody"] = [{"partId": "text", "blobId": f"body:{row['id']}", "size":
                              len(row["text"] or ""), "type": "text/plain"}]
        email["htmlBody"] = ([{"partId": "html", "blobId": f"body:{row['id']}",
                               "size": len(row["html"] or ""), "type": "text/html"}]
                             if row["html"] else [])
    return email


def _row(conn, address_id: str, email_id: str):
    return conn.execute("SELECT * FROM messages WHERE address_id = ? AND id = ?",
                        (address_id, email_id)).fetchone()


# --------------------------------------------------------------------------- the app


def attach(app: FastAPI, conn: sqlite3.Connection) -> None:
    """mount the jmap endpoints on the existing app: same process, same store."""

    def session_for(request: Request) -> dict:
        who = _authenticate(conn, request)
        address = who["address"]
        base = str(request.base_url).rstrip("/")
        account = address.id
        return {
            "capabilities": CAPABILITIES,
            "accounts": {
                account: {
                    "name": address.address,
                    "isPersonal": True,
                    "isReadOnly": False,
                    "accountCapabilities": {"urn:ietf:params:jmap:mail": {
                        "maxMailboxesPerEmail": 20, "maxMailboxDepth": 10,
                        "maxSizeMailboxName": 200, "maxSizeAttachmentsPerEmail": 25_000_000,
                        "emailQuerySortOptions": ["receivedAt", "sentAt", "from", "to",
                                                  "subject", "size"],
                        "mayCreateTopLevelMailbox": False}},
                }
            },
            "primaryAccounts": {"urn:ietf:params:jmap:mail": account},
            "username": address.address,
            "apiUrl": f"{base}/jmap/api",
            "downloadUrl": f"{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?accept={{type}}",
            "uploadUrl": f"{base}/jmap/upload/{{accountId}}/",
            "eventSourceUrl": f"{base}/jmap/eventsource/?types={{types}}&closeafter={{closeafter}}&ping={{ping}}",
            "state": _state(conn, account),
        }

    @app.get("/.well-known/jmap")
    def well_known(request: Request):
        return session_for(request)

    @app.get("/jmap/session")
    def session_resource(request: Request):
        return session_for(request)

    @app.post("/jmap/api")
    async def api(request: Request):
        who = _authenticate(conn, request)
        address_id = who["address"].id
        body = await request.json()
        using = body.get("using") or []
        if "urn:ietf:params:jmap:core" not in using:
            return JSONResponse(status_code=400, content={
                "type": "urn:ietf:params:jmap:error:unknownCapability",
                "detail": "urn:ietf:params:jmap:core is required"})

        results: dict[str, dict] = {}
        responses = []
        for name, args, tag in body.get("methodCalls") or []:
            args = _resolve(args, results)
            try:
                result = _call(name, args, address_id, conn)
            except HTTPException as exc:
                result = {"type": f"urn:ietf:params:jmap:error:{exc.status_code}",
                          "status": exc.status_code, "detail": str(exc.detail)}
            results[tag] = result
            responses.append([name, result, tag])
        return {"methodResponses": responses, "sessionState": _state(conn, address_id)}

    @app.get("/jmap/download/{account_id}/{blob_id}/{name}")
    def download(account_id: str, blob_id: str, name: str, request: Request,
                 accept: str | None = None):
        who = _authenticate(conn, request)
        if account_id != who["address"].id:
            raise HTTPException(404, "no such account")
        if blob_id.startswith("body:"):
            row = _row(conn, account_id, blob_id[5:])
            if not row:
                raise HTTPException(404, "no such blob")
            return Response(content=(row["text"] or "").encode(),
                            media_type="text/plain; charset=utf-8")
        try:
            row, data = attachments.read(conn, who["tenant_id"], blob_id)
        except attachments.AttachmentError as exc:
            raise HTTPException(404, str(exc)) from exc
        return Response(content=data, media_type=row["content_type"] or "application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{row["filename"]}"'})

    @app.get("/jmap/eventsource/")
    async def eventsource(request: Request, types: str = "*", closeafter: str = "no",
                          ping: int = 30):
        """push, the cheap way: a state string on a timer, which is all a sync needs."""
        who = _authenticate(conn, request)
        address_id = who["address"].id

        async def stream():
            import asyncio
            last = None
            ticks = 0
            while True:
                if await request.is_disconnected():
                    break
                state = _state(conn, address_id)
                if state != last:
                    last = state
                    yield f"event: state\ndata: {json.dumps({'@type': 'StateChange', 'changed': {address_id: {'Email': state}}})}\n\n"
                else:
                    yield f"event: ping\ndata: {json.dumps({'@type': 'Ping'})}\n\n"
                ticks += 1
                if closeafter == "state" and ticks > 1:
                    break
                await asyncio.sleep(max(1, ping))

        return StreamingResponse(stream(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache"})

    @app.post("/jmap/upload/{account_id}/")
    def upload_not_yet(account_id: str):
        raise HTTPException(501, "upload arrives with tier two (Email/import)")


def _resolve(value, results: dict):
    """a back-reference is {"resultOf": tag, "name": ..., "path": "/ids"}."""
    if isinstance(value, dict):
        if "resultOf" in value:
            target = results.get(value["resultOf"], {})
            path = value.get("path") or ""
            for piece in [p for p in str(path).split("/") if p]:
                if isinstance(target, dict):
                    target = target.get(piece)
                elif isinstance(target, list) and piece.isdigit():
                    target = target[int(piece)]
                else:
                    return None
            return target
        # "#ids" is the spec's way of saying "the ids argument comes from another call"
        return {(key[1:] if key.startswith("#") else key): _resolve(item, results)
                for key, item in value.items()}
    if isinstance(value, list):
        return [_resolve(item, results) for item in value]
    return value


def _call(name: str, args: dict, address_id: str, conn: sqlite3.Connection) -> dict:
    account_id = args.get("accountId") or address_id
    if account_id != address_id:
        raise HTTPException(404, "no such account")

    if name == "Mailbox/get":
        items = _mailboxes(conn, address_id)
        ids = args.get("ids")
        if ids:
            items = [m for m in items if m["id"] in ids]
        return {"accountId": account_id, "state": _state(conn, address_id),
                "list": items, "notFound": []}

    if name == "Mailbox/changes":
        return {"accountId": account_id, "oldState": args.get("sinceState"),
                "newState": _state(conn, address_id), "hasMoreChanges": False,
                "created": [], "updated": [], "destroyed": []}

    if name == "Email/query":
        condition = args.get("filter") or {}
        mailbox = condition.get("inMailbox") or "inbox"
        ids = _email_ids(
            conn, address_id, mailbox,
            unread=condition.get("notKeyword") == "$seen",
            text=condition.get("text"),
            from_=condition.get("from"),
            subject=condition.get("subject"),
            before=condition.get("before"), after=condition.get("after"),
            limit=int(args.get("limit") or 50) + int(args.get("position") or 0))
        position = int(args.get("position") or 0)
        window = ids[position:]
        return {"accountId": account_id, "queryState": _state(conn, address_id),
                "canCalculateChanges": False, "position": position,
                "ids": window, "total": len(ids)}

    if name == "Email/get":
        ids = args.get("ids") or []
        properties = set(args.get("properties") or [])
        want_body = "bodyValues" in properties or "textBody" in properties
        items, missing = [], []
        for email_id in ids[:256]:
            row = _row(conn, address_id, email_id)
            if row:
                items.append(_email(conn, row, address_id, want_body=want_body))
            else:
                missing.append(email_id)
        return {"accountId": account_id, "state": _state(conn, address_id),
                "list": items, "notFound": missing}

    if name == "Thread/get":
        ids = args.get("ids") or []
        items = []
        for thread_id in ids:
            rows = conn.execute(
                "SELECT id FROM messages WHERE address_id = ? AND thread_id = ? ORDER BY rowid",
                (address_id, thread_id)).fetchall()
            if rows:
                items.append({"id": thread_id, "emailIds": [r["id"] for r in rows]})
        return {"accountId": account_id, "state": _state(conn, address_id),
                "list": items, "notFound": []}

    if name == "Email/changes":
        since = str(args.get("sinceState") or "s0").lstrip("s")
        try:
            since_rowid = int(since or 0)
        except ValueError:
            raise HTTPException(400, "that state string is not one of ours") from None
        rows = conn.execute(
            "SELECT id FROM messages WHERE address_id = ? AND rowid > ? ORDER BY rowid",
            (address_id, since_rowid)).fetchall()
        return {"accountId": account_id, "oldState": args.get("sinceState"),
                "newState": _state(conn, address_id), "hasMoreChanges": False,
                "created": [r["id"] for r in rows], "updated": [], "destroyed": []}

    if name == "Identity/get":
        found = addr.get(conn, _tenant(conn), address_id)
        return {"accountId": account_id, "state": _state(conn, address_id), "list": [{
            "id": address_id, "name": found.label or found.local_part,
            "email": found.address, "replyTo": None, "bcc": None, "textSignature": "",
            "htmlSignature": "", "mayDelete": False}], "notFound": []}

    raise HTTPException(400, f"{name} is not implemented in tier one")
