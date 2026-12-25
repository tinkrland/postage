"""mailflow: build, sign, store, queue, deliver — in that order, in one place.

what changed when postage stopped borrowing other people's mailboxes: there is no
transport table any more. every message leaves through `delivery`, which resolves the
recipient's mx and speaks smtp itself. `transport` in the api response now describes
how it will travel (direct, smarthost, or local) rather than which vendor holds it.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from . import delivery, dnsauth, mime, routing, trust, webhooks
from .addresses import AddressError, get as get_address
from .db import audit, new_id, now, row_to_dict


class SendError(ValueError):
    pass


# --------------------------------------------------------------------------- signatures


def signature_for(conn: sqlite3.Connection, tenant_id: str, *,
                  signature_id: str | None = None, agent_ref: str | None = None) -> dict | None:
    if signature_id:
        row = conn.execute("SELECT * FROM signatures WHERE tenant_id = ? AND id = ?",
                           (tenant_id, signature_id)).fetchone()
    elif agent_ref:
        row = conn.execute(
            "SELECT * FROM signatures WHERE tenant_id = ? AND agent_ref = ? ORDER BY is_default DESC LIMIT 1",
            (tenant_id, agent_ref)).fetchone()
    else:
        row = conn.execute(
            "SELECT * FROM signatures WHERE tenant_id = ? ORDER BY is_default DESC LIMIT 1",
            (tenant_id,)).fetchone()
    return row_to_dict(row)


def add_signature(conn: sqlite3.Connection, tenant_id: str, *, name: str, html: str,
                  text: str | None = None, agent_ref: str | None = None,
                  is_default: bool = False, white_label: bool = True) -> dict:
    plain = text if text is not None else mime.html_to_text(html)
    if white_label:
        probe = mime.strip_addresses(html)
        if "satchel" in probe.lower():
            raise SendError("white_label signature names satchel; drop the mark or set white_label=False")
    if is_default:
        conn.execute("UPDATE signatures SET is_default = 0 WHERE tenant_id = ?", (tenant_id,))
    sid = new_id("sig")
    ts = now()
    conn.execute(
        "INSERT INTO signatures (id, tenant_id, agent_ref, name, html, text, is_default,"
        " white_label, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (sid, tenant_id, agent_ref, name, html, plain, 1 if is_default else 0,
         1 if white_label else 0, ts, ts),
    )
    conn.commit()
    return row_to_dict(conn.execute("SELECT * FROM signatures WHERE id = ?", (sid,)).fetchone())


# --------------------------------------------------------------------------- outbound


def _ancestry(in_reply_to: str | None, refs: list[str] | None) -> list[str]:
    """who this message answers, nearest first.

    In-Reply-To names the direct parent; References carries the whole chain, oldest
    first. Walking it backwards means a reply to a reply still lands in the thread it
    belongs to, which is the case a single-hop lookup gets wrong.
    """
    candidates = []
    if in_reply_to:
        candidates.append(in_reply_to)
    for ref in reversed(refs or []):
        if ref not in candidates:
            candidates.append(ref)
    return candidates


def resolve_thread(conn: sqlite3.Connection, tenant_id: str, *, in_reply_to: str | None = None,
                   refs: list[str] | None = None, address_id: str | None = None,
                   counterparty: str | None = None, subject: str = "") -> str:
    """the thread this message belongs to, joining an existing one when we can prove it."""
    for candidate in _ancestry(in_reply_to, refs):
        row = conn.execute(
            "SELECT thread_id FROM messages WHERE tenant_id = ? AND message_id = ?"
            " AND thread_id IS NOT NULL", (tenant_id, candidate)).fetchone()
        if row and row["thread_id"]:
            return row["thread_id"]
    thread_id = new_id("thr")
    conn.execute(
        "INSERT INTO threads (id, tenant_id, address_id, counterparty, subject,"
        " last_message_at, message_count, created_at) VALUES (?,?,?,?,?,?,0,?)",
        (thread_id, tenant_id, address_id, counterparty, subject, now(), now()))
    return thread_id


def bump_thread(conn: sqlite3.Connection, thread_id: str) -> None:
    conn.execute("UPDATE threads SET last_message_at = ?, message_count = message_count + 1"
                 " WHERE id = ?", (now(), thread_id))


def _domain_for(conn: sqlite3.Connection, address: str) -> dict | None:
    from .domains import zone_for
    return zone_for(conn, address)


def _transport(conn: sqlite3.Connection, sender: str) -> dict:
    from .domains import zone_for
    local = zone_for(conn, sender)
    if not local:
        raise SendError(f"{sender} is not on a domain we host")
    if delivery.SMARTHOST:
        return {"id": "smarthost", "mode": "smarthost", "host": delivery.SMARTHOST}
    return {"id": "direct", "mode": "direct", "host": dnsauth.MAIL_HOST,
            "port": delivery.PORT, "mx": True}


def send(conn: sqlite3.Connection, tenant_id: str, *, sender: str, to: list[str],
         subject: str, text: str, html: str | None = None,
         signature_id: str | None = None, at: str | None = None,
         requires_review: bool = False, idempotency_key: str | None = None,
         cc: list[str] | None = None, in_reply_to: str | None = None,
         references: list[str] | None = None) -> dict:
    address = get_address(conn, tenant_id, sender)
    if not address:
        raise SendError(f"{sender} is not an address we host")
    if address.kind not in ("inbox", "masked"):
        raise SendError(f"a {address.kind} cannot send; send from its inbox")

    signature = signature_for(conn, tenant_id, signature_id=signature_id,
                              agent_ref=address.agent_ref)
    body_text, body_html = text, html
    if signature:
        body_text = f"{text}\n\n{signature['text']}".strip()
        if body_html or signature["html"]:
            body_html = f"{html or mime.text_to_html(text)}<br><br>{signature['html']}"

    raw_text, message_id = mime.build(
        sender=address.address, to=to, subject=subject, text=body_text,
        html=body_html or "", cc=cc or [], in_reply_to=in_reply_to,
        references=references)
    raw = raw_text.encode("utf-8", "surrogateescape")
    return _commit_outbound(conn, tenant_id, address, to + (cc or []), raw,
                            subject=subject, text=body_text, html=body_html,
                            at=at, requires_review=requires_review,
                            idempotency_key=idempotency_key, in_reply_to=in_reply_to,
                            references=references)


def send_raw(conn: sqlite3.Connection, tenant_id: str, *, sender: str,
             recipients: list[str], raw: bytes, source: str = "smtp") -> dict:
    """used by the submission listener: the message already exists, we sign and queue it."""
    address = get_address(conn, tenant_id, sender)
    if not address:
        raise SendError(f"{sender} is not an address we host")
    headers, body = mime.split(raw)
    return _commit_outbound(
        conn, tenant_id, address, recipients, raw,
        subject=mime.header_value(headers, "Subject") or "",
        text=body.decode("utf-8", "surrogateescape"),
        html=None, at=None, requires_review=False, idempotency_key=None,
        in_reply_to=mime.header_value(headers, "In-Reply-To"),
        references=mime.parse(raw.decode("utf-8", "surrogateescape")).get("refs") or [],
        flush_now=False,
    )


def _commit_outbound(conn: sqlite3.Connection, tenant_id: str, address, recipients: list[str],
                     raw: bytes, *, subject: str, text: str, html: str | None,
                     at: str | None, requires_review: bool, idempotency_key: str | None,
                     in_reply_to: str | None, references: list[str] | None = None,
                     flush_now: bool = True) -> dict:
    if not recipients:
        raise SendError("no recipients")

    if idempotency_key:
        existing = conn.execute(
            "SELECT * FROM send_jobs WHERE tenant_id = ? AND idempotency_key = ?",
            (tenant_id, idempotency_key)).fetchone()
        if existing:
            job = row_to_dict(existing)
            return {"send_job": job, "transport": _transport(conn, address.address),
                    "delivery": {"status": job["status"], "duplicate": True}}

    domain = _domain_for(conn, address.address)
    signed = delivery.sign(conn, domain, raw) if domain else raw

    if at:
        status, requires_review = "scheduled", requires_review
    elif requires_review:
        status = "review"
    else:
        status = "queued"

    signed_headers, _ = mime.split(signed)
    message_id = mime.header_value(signed_headers, "Message-ID")
    refs = references or mime.parse(signed.decode("utf-8", "surrogateescape")).get("refs") or []
    thread_id = resolve_thread(conn, tenant_id, in_reply_to=in_reply_to, refs=refs,
                               address_id=address.id, counterparty=recipients[0], subject=subject)

    mid = new_id("msg")
    conn.execute(
        "INSERT INTO messages (id, tenant_id, thread_id, address_id, direction, from_addr,"
        " to_addrs, cc_addrs, subject, text, html, message_id, in_reply_to, refs, status,"
        " extracted, attachments, via, raw, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (mid, tenant_id, thread_id, address.id, "outbound", address.address,
         json.dumps(recipients), "[]", subject, text, html,
         message_id, in_reply_to, json.dumps(refs), status,
         json.dumps({"signed": bool(domain)}), "[]", "smtp" if domain else "none",
         signed.decode("utf-8", "surrogateescape"), now()),
    )
    bump_thread(conn, thread_id)
    job_id = new_id("job")
    conn.execute(
        "INSERT INTO send_jobs (id, tenant_id, address_id, message_id, transport, status,"
        " scheduled_at, requires_review, idempotency_key, attempts, payload, created_at,"
        " updated_at) VALUES (?,?,?,?,?,?,?,?,?,0,?,?,?)",
        (job_id, tenant_id, address.id, mid, "direct" if not delivery.SMARTHOST else "smarthost",
         status, at, 1 if requires_review else 0, idempotency_key,
         json.dumps({"to": recipients, "subject": subject}), now(), now()),
    )
    conn.commit()

    result = {"send_job": row_to_dict(conn.execute(
        "SELECT * FROM send_jobs WHERE id = ?", (job_id,)).fetchone()),
        "transport": _transport(conn, address.address),
        "delivery": {"status": status, "message_id": mid, "attempts": []}}

    if status == "queued":
        delivery.queue(conn, tenant_id, message_id=mid, send_job_id=job_id, recipients=recipients)
        if not flush_now:
            # an smtp session must answer before it goes looking for a stranger's mx.
            # the queue worker picks this up; see `postage queue flush`.
            result["delivery"] = {"status": "queued", "message_id": mid, "attempts": []}
            audit(conn, tenant_id, "message.send", target=mid, surface="mail_api",
                  detail={"status": "queued", "to": recipients})
            return result
        results = delivery.flush(conn, tenant_id)
        attempts = [a for r in results if r.message_id == mid for a in r.attempts]
        result["send_job"] = row_to_dict(conn.execute(
            "SELECT * FROM send_jobs WHERE id = ?", (job_id,)).fetchone())
        result["delivery"] = {
            "status": row_to_dict(conn.execute(
                "SELECT status FROM send_jobs WHERE id = ?", (job_id,)).fetchone())["status"],
            "message_id": mid,
            "attempts": [a.__dict__ for a in attempts],
        }
    audit(conn, tenant_id, "message.send", target=mid, surface="mail_api",
          detail={"status": result["delivery"]["status"], "to": recipients})
    return result


def approve(conn: sqlite3.Connection, tenant_id: str, job_id: str,
            *, approved_by: str = "cli") -> dict:
    job = row_to_dict(conn.execute(
        "SELECT * FROM send_jobs WHERE tenant_id = ? AND id = ?", (tenant_id, job_id)).fetchone())
    if not job:
        raise SendError(f"no send job {job_id}")
    if job["status"] not in ("review", "scheduled"):
        raise SendError(f"job is {job['status']}, nothing to approve")
    conn.execute(
        "UPDATE send_jobs SET status = 'queued', approved_at = ?, updated_at = ? WHERE id = ?",
        (now(), now(), job_id))
    conn.commit()
    recipients = json.loads(job["payload"]).get("to", [])
    delivery.queue(conn, tenant_id, message_id=job["message_id"], send_job_id=job_id,
                   recipients=recipients)
    results = delivery.flush(conn, tenant_id)
    attempts = [a.__dict__ for r in results if r.message_id == job["message_id"] for a in r.attempts]
    audit(conn, tenant_id, "message.approve", target=job_id, actor=approved_by, surface="mail_api")
    return {"send_job": row_to_dict(conn.execute(
        "SELECT * FROM send_jobs WHERE id = ?", (job_id,)).fetchone()),
        "attempts": attempts}


# --------------------------------------------------------------------------- inbound


def ingest(conn: sqlite3.Connection, tenant_id: str, payload: dict, *,
           provider: str = "webhook", check_dkim: bool = False,
           recipients: list[str] | None = None) -> dict:
    if payload.get("raw"):
        raw_bytes = payload["raw"].encode("utf-8", "surrogateescape")
        parsed = mime.parse(payload["raw"])
        parsed["raw"] = payload["raw"]
    else:
        parsed = {
            "from": payload.get("from", ""),
            "to": payload.get("to") or [],
            "cc": payload.get("cc") or [],
            "subject": payload.get("subject", ""),
            "text": payload.get("text", ""),
            "html": payload.get("html", ""),
            "message_id": payload.get("message_id"),
            "in_reply_to": payload.get("in_reply_to"),
        }
        raw_bytes = b""

    # the envelope is the truth. a header can lie, omit bcc recipients, or be absent.
    if recipients is None:
        recipients = parsed["to"] if isinstance(parsed["to"], list) else [parsed["to"]]
    if not recipients:
        raise SendError("inbound payload has no recipients")

    scored = trust.score(parsed["subject"], parsed["text"], parsed["html"])
    extracted = trust.extract(parsed["subject"], parsed["text"], parsed["html"])
    if check_dkim and raw_bytes:
        verdict = dnsauth.verify_inbound(raw_bytes)
        extracted["dkim"] = {"ok": verdict.ok, "reason": verdict.reason,
                             "domain": verdict.domain, "selector": verdict.selector}

    results = []
    for recipient in recipients:
        route = routing.resolve(conn, tenant_id, recipient)
        if route.action in ("reject", "drop"):
            results.append({**route.to_dict(), "stored": False})
            continue

        # alias and relay mail is filed on the inbox behind them: an agent should see
        # one conversation history, not one per address spelling.
        storage_id = route.deliver_to if route.matched in ("inbox", "alias", "relay", "catch_all") else route.address_id
        if storage_id and "@" in str(storage_id):
            storage_id = None

        thread_id = resolve_thread(
            conn, tenant_id, in_reply_to=parsed.get("in_reply_to"),
            refs=parsed.get("refs") or [], address_id=storage_id,
            counterparty=parsed["from"], subject=parsed["subject"])

        mid = new_id("msg")
        conn.execute(
            "INSERT INTO messages (id, tenant_id, thread_id, address_id, direction, from_addr,"
            " to_addrs, cc_addrs, subject, text, html, message_id, in_reply_to, refs, status,"
            " trust_score, trust_verdict, extracted, attachments, via, raw, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (mid, tenant_id, thread_id, storage_id, "inbound", parsed["from"],
             json.dumps(recipients), json.dumps(parsed["cc"]), parsed["subject"],
             parsed["text"], parsed["html"], parsed["message_id"], parsed["in_reply_to"],
             json.dumps(parsed.get("refs") or []),
             "quarantined" if scored["verdict"] == "hostile" else "received",
             scored["score"], scored["verdict"], json.dumps(extracted),
             json.dumps(payload.get("attachments", [])), provider,
             parsed.get("raw"), now()))
        bump_thread(conn, thread_id)
        conn.commit()
        webhooks.enqueue(conn, tenant_id, "message.received", {
            "message_id": mid, "thread_id": thread_id, "address_id": storage_id,
            "from": parsed["from"], "to": recipients, "subject": parsed["subject"],
            "text": parsed["text"], "received_at": now(),
            "trust": scored, "extracted": extracted,
        }, message_id=mid)

        results.append({
            **route.to_dict(), "stored": True, "message_id": mid, "thread_id": thread_id,
            "address_id": storage_id, "matched_address_id": route.address_id,
            "trust": scored, "extracted": extracted,
        })
    return {"results": results}


# --------------------------------------------------------------------------- reading


def messages(conn: sqlite3.Connection, tenant_id: str, *, address_id: str | None = None,
             direction: str | None = None, limit: int = 50) -> list[dict]:
    sql = ("SELECT id, thread_id, address_id, direction, from_addr, to_addrs, subject,"
           " status, trust_verdict, created_at FROM messages WHERE tenant_id = ?")
    params: list = [tenant_id]
    if address_id:
        sql += " AND address_id = ?"
        params.append(address_id)
    if direction:
        sql += " AND direction = ?"
        params.append(direction)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    return [row_to_dict(r) for r in conn.execute(sql, params).fetchall()]


def threads(conn: sqlite3.Connection, tenant_id: str, *, address_id: str | None = None,
            limit: int = 50) -> list[dict]:
    sql = "SELECT * FROM threads WHERE tenant_id = ?"
    params: list = [tenant_id]
    if address_id:
        sql += " AND address_id = ?"
        params.append(address_id)
    sql += " ORDER BY last_message_at DESC LIMIT ?"
    params.append(limit)
    return [row_to_dict(r) for r in conn.execute(sql, params).fetchall()]


def thread(conn: sqlite3.Connection, tenant_id: str, thread_id: str) -> dict:
    head = row_to_dict(conn.execute(
        "SELECT * FROM threads WHERE tenant_id = ? AND id = ?", (tenant_id, thread_id)).fetchone())
    if not head:
        raise SendError(f"no thread {thread_id}")
    rows = conn.execute(
        "SELECT id, direction, from_addr, to_addrs, subject, text, status, trust_verdict,"
        " created_at FROM messages WHERE tenant_id = ? AND thread_id = ? ORDER BY created_at",
        (tenant_id, thread_id),
    ).fetchall()
    return {"thread": head, "messages": [row_to_dict(r) for r in rows]}
