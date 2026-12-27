"""attachments: bytes on disk, a row in the database, and a path that never escapes.

the rule that matters: a filename from the internet is hostile input. `Content-Disposition`
arrives with `../../etc/passwd`, with a 400-byte name, with a null byte, with a right-to-left
override that makes `invoice.exe` look like `invoice.txt`. so nothing here uses the name the
sender chose as a path. the file is stored under its id, and the original name is kept as a
label that a client sees and never a directory it writes to.

the second rule: size is checked before the body is read, not after. a 2gb attachment should
be refused at the door, not discovered after it fills a disk.
"""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import unicodedata
from email import message_from_bytes, policy
from email.message import Message
from pathlib import Path

from . import attachment_text
from .db import new_id, now, row_to_dict

DATA_DIR = Path(os.environ.get("POSTAGE_DATA_DIR", str(Path.home() / ".postage" / "files")))
MAX_ATTACHMENT = int(os.environ.get("POSTAGE_MAX_ATTACHMENT", str(25 * 1024 * 1024)))
INLINE = ("image/png", "image/jpeg", "image/gif", "image/webp")


class AttachmentError(ValueError):
    pass


def safe_name(name: str | None, fallback: str = "attachment") -> str:
    """what we show a client. never what we use as a path."""
    text = unicodedata.normalize("NFKD", (name or "").strip())
    text = text.replace("\x00", "")
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = text.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]      # no directories, either slash
    text = text.strip(" .")                                  # no leading dot, no trailing dot
    text = text[:180] or fallback
    return text


def _path(tenant_id: str, attachment_id: str) -> Path:
    return DATA_DIR / tenant_id / attachment_id[:2] / attachment_id


def save(conn: sqlite3.Connection, tenant_id: str, *, filename: str | None,
         content_type: str | None, data: bytes, message_id: str | None = None,
         draft_id: str | None = None, inline: bool = False) -> dict:
    if len(data) > MAX_ATTACHMENT:
        raise AttachmentError(f"attachment is {len(data)} bytes; the limit is {MAX_ATTACHMENT}")
    attachment_id = new_id("att")
    target = _path(tenant_id, attachment_id)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    name = safe_name(filename)
    # read the file now, deterministically: the same bytes give the same text, and a
    # caller never has to wonder whether a search covers what is inside an attachment
    read = attachment_text.text_of(data, content_type or "", name)
    conn.execute(
        "INSERT INTO attachments (id, tenant_id, message_id, draft_id, filename,"
        " content_type, size, sha256, path, inline, text, text_method, text_chars,"
        " text_reason, text_at, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (attachment_id, tenant_id, message_id, draft_id, name,
         (content_type or "application/octet-stream").split(";")[0].strip(),
         len(data), hashlib.sha256(data).hexdigest(), str(target), 1 if inline else 0,
         read["text"], read["method"], read["chars"], read["reason"], now(), now()))
    conn.commit()
    return {"id": attachment_id, "filename": name, "content_type": content_type,
            "size": len(data), "text_chars": read["chars"], "text_method": read["method"],
            "text_reason": read["reason"]}


def from_raw(conn: sqlite3.Connection, tenant_id: str, raw: bytes,
             *, message_id: str | None = None) -> list[dict]:
    """walk a received message and keep everything that is not the body."""
    if not raw:
        return []
    try:
        parsed: Message = message_from_bytes(raw, policy=policy.default)
    except Exception:
        return []
    if not parsed.is_multipart():
        return []
    kept = []
    for part in parsed.walk():
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        content_type = (part.get_content_type() or "").lower()
        is_body = content_type in ("text/plain", "text/html") and disposition != "attachment"
        if is_body:
            continue
        if disposition not in ("attachment", "inline") and not part.get_filename():
            continue
        try:
            data = part.get_payload(decode=True) or b""
        except Exception:
            continue
        if not data:
            continue
        try:
            kept.append(save(conn, tenant_id, filename=part.get_filename(),
                             content_type=content_type, data=data, message_id=message_id,
                             inline=disposition == "inline" and content_type in INLINE))
        except AttachmentError:
            kept.append({"error": "too large", "filename": safe_name(part.get_filename()),
                         "size": len(data)})
    return kept


def get(conn: sqlite3.Connection, tenant_id: str, attachment_id: str) -> dict:
    row = conn.execute("SELECT * FROM attachments WHERE tenant_id = ? AND id = ?",
                       (tenant_id, attachment_id)).fetchone()
    if not row:
        raise AttachmentError(f"no attachment {attachment_id}")
    return row_to_dict(row)


def read(conn: sqlite3.Connection, tenant_id: str, attachment_id: str) -> tuple[dict, bytes]:
    row = get(conn, tenant_id, attachment_id)
    path = Path(row["path"])
    if not path.exists():
        raise AttachmentError("the stored file is gone")
    return row, path.read_bytes()


def for_message(conn: sqlite3.Connection, tenant_id: str, message_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT id, filename, content_type, size, sha256, inline FROM attachments"
        " WHERE tenant_id = ? AND message_id = ? ORDER BY created_at",
        (tenant_id, message_id)).fetchall()
    return [row_to_dict(r) for r in rows]


def for_draft(conn: sqlite3.Connection, tenant_id: str, draft_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT id, filename, content_type, size, sha256 FROM attachments"
        " WHERE tenant_id = ? AND draft_id = ? ORDER BY created_at",
        (tenant_id, draft_id)).fetchall()
    return [row_to_dict(r) for r in rows]


def attach_to_message(conn: sqlite3.Connection, tenant_id: str, *,
                      attachment_ids: list[str], message_id: str) -> None:
    for attachment_id in attachment_ids:
        get(conn, tenant_id, attachment_id)          # ownership check before the update
        conn.execute("UPDATE attachments SET message_id = ? WHERE tenant_id = ? AND id = ?",
                     (message_id, tenant_id, attachment_id))
    conn.commit()
