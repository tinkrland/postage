"""drafts: a message that has not happened yet.

this is the shape an agent needs when a human is in the loop. compose now, let the human
read it, send later. the row is separate from a send job because a draft is edited many
times before it becomes one, and because a draft that is never sent should leave no trace
in the outbox.

two rules worth stating:

**a draft is not a message.** nothing is signed, nothing is queued, and no message id
exists until `send` runs. an agent that composes ten drafts and sends one has created one
message.

**sending a draft is the same path as any other send.** it goes through `sending.send`,
which means the review gate, the signature, dkim and the queue all behave identically.
a second send path would be a second set of bugs.
"""
from __future__ import annotations

import json
import sqlite3

from . import attachments as atts
from .db import new_id, now, row_to_dict


class DraftError(ValueError):
    pass


def _row(conn: sqlite3.Connection, tenant_id: str, draft_id: str) -> dict:
    row = conn.execute("SELECT * FROM drafts WHERE tenant_id = ? AND id = ?",
                       (tenant_id, draft_id)).fetchone()
    if not row:
        raise DraftError(f"no draft {draft_id}")
    return row_to_dict(row)


def _out(conn: sqlite3.Connection, tenant_id: str, row: dict) -> dict:
    row = dict(row)
    for key in ("to_addrs", "cc_addrs", "bcc_addrs", "refs"):
        row[key] = json.loads(row.get(key) or "[]")
    row["attachments"] = atts.for_draft(conn, tenant_id, row["id"])
    return row


def create(conn: sqlite3.Connection, tenant_id: str, *, address_id: str,
           to: list[str] | None = None, cc: list[str] | None = None,
           bcc: list[str] | None = None, subject: str = "", text: str = "",
           html: str | None = None, in_reply_to: str | None = None,
           refs: list[str] | None = None, scheduled_at: str | None = None,
           attachment_ids: list[str] | None = None) -> dict:
    if not to:
        raise DraftError("a draft needs at least one recipient")
    draft_id = new_id("drf")
    conn.execute(
        "INSERT INTO drafts (id, tenant_id, address_id, to_addrs, cc_addrs, bcc_addrs,"
        " subject, text, html, in_reply_to, refs, attachments, scheduled_at, status,"
        " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,'[]',?, 'draft', ?, ?)",
        (draft_id, tenant_id, address_id, json.dumps(to), json.dumps(cc or []),
         json.dumps(bcc or []), subject, text, html, in_reply_to, json.dumps(refs or []),
         scheduled_at, now(), now()))
    for attachment_id in attachment_ids or []:
        atts.get(conn, tenant_id, attachment_id)
        conn.execute("UPDATE attachments SET draft_id = ? WHERE tenant_id = ? AND id = ?",
                     (draft_id, tenant_id, attachment_id))
    conn.commit()
    return _out(conn, tenant_id, _row(conn, tenant_id, draft_id))


def update(conn: sqlite3.Connection, tenant_id: str, draft_id: str, patch: dict) -> dict:
    current = _row(conn, tenant_id, draft_id)
    if current["status"] != "draft":
        raise DraftError(f"draft is {current['status']} and cannot be edited")
    fields: dict = {}
    for key, column in (("to", "to_addrs"), ("cc", "cc_addrs"), ("bcc", "bcc_addrs"),
                        ("refs", "refs")):
        if key in patch:
            fields[column] = json.dumps(patch[key] or [])
    for key in ("subject", "text", "html", "in_reply_to", "scheduled_at"):
        if key in patch:
            fields[key] = patch[key]
    if fields:
        fields["updated_at"] = now()
        assignments = ", ".join(f"{name} = ?" for name in fields)
        conn.execute(f"UPDATE drafts SET {assignments} WHERE tenant_id = ? AND id = ?",
                     (*fields.values(), tenant_id, draft_id))
    for attachment_id in patch.get("attachment_ids") or []:
        atts.get(conn, tenant_id, attachment_id)
        conn.execute("UPDATE attachments SET draft_id = ? WHERE tenant_id = ? AND id = ?",
                     (draft_id, tenant_id, attachment_id))
    for attachment_id in patch.get("remove_attachment_ids") or []:
        conn.execute("DELETE FROM attachments WHERE tenant_id = ? AND id = ? AND draft_id = ?",
                     (tenant_id, attachment_id, draft_id))
    conn.commit()
    return _out(conn, tenant_id, _row(conn, tenant_id, draft_id))


def list_drafts(conn: sqlite3.Connection, tenant_id: str, *, address_id: str | None = None,
                status: str | None = "draft", limit: int = 50) -> list[dict]:
    sql = "SELECT * FROM drafts WHERE tenant_id = ?"
    params: list = [tenant_id]
    if address_id:
        sql += " AND address_id = ?"
        params.append(address_id)
    if status:
        sql += " AND status = ?"
        params.append(status)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    return [_out(conn, tenant_id, row_to_dict(r)) for r in conn.execute(sql, params).fetchall()]


def get(conn: sqlite3.Connection, tenant_id: str, draft_id: str) -> dict:
    return _out(conn, tenant_id, _row(conn, tenant_id, draft_id))


def discard(conn: sqlite3.Connection, tenant_id: str, draft_id: str) -> dict:
    _row(conn, tenant_id, draft_id)
    conn.execute("UPDATE drafts SET status = 'discarded', updated_at = ?"
                 " WHERE tenant_id = ? AND id = ?", (now(), tenant_id, draft_id))
    conn.commit()
    return _out(conn, tenant_id, _row(conn, tenant_id, draft_id))


def send(conn: sqlite3.Connection, tenant_id: str, draft_id: str, *,
         requires_review: bool = False) -> dict:
    """turn the draft into a real send. same path as any other message."""
    from . import events, sending

    draft = _out(conn, tenant_id, _row(conn, tenant_id, draft_id))
    if draft["status"] != "draft":
        raise DraftError(f"draft is {draft['status']}")

    from .addresses import get as get_address
    address = get_address(conn, tenant_id, draft["address_id"])
    if not address:
        raise DraftError("the inbox this draft belongs to is gone")

    payload = []
    for item in draft["attachments"]:
        row, data = atts.read(conn, tenant_id, item["id"])
        payload.append({"filename": row["filename"], "content_type": row["content_type"],
                        "data": data})

    result = sending.send(
        conn, tenant_id, sender=address.address, to=draft["to_addrs"],
        cc=draft["cc_addrs"] or None, bcc=draft["bcc_addrs"] or None,
        subject=draft["subject"], text=draft["text"], html=draft["html"],
        in_reply_to=draft["in_reply_to"], references=draft["refs"] or None,
        at=draft["scheduled_at"], requires_review=requires_review,
        attachments=payload)

    conn.execute("UPDATE drafts SET status = 'sent', send_job_id = ?, updated_at = ?"
                 " WHERE tenant_id = ? AND id = ?",
                 (result["send_job"]["id"], now(), tenant_id, draft_id))
    conn.commit()
    events.emit(conn, tenant_id, "draft.sent", address_id=address.id,
                message_id=result["delivery"].get("message_id"),
                payload={"draft_id": draft_id, "send_job_id": result["send_job"]["id"]})
    return {**result, "draft": _out(conn, tenant_id, _row(conn, tenant_id, draft_id))}
