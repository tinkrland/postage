"""mailflow: build, sign, store, queue, deliver — in that order, in one place.

what changed when postage stopped borrowing other people's mailboxes: there is no
transport table any more. every message leaves through `delivery`, which resolves the
recipient's mx and speaks smtp itself. `transport` in the api response now describes
how it will travel (direct, smarthost, or local) rather than which vendor holds it.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone

from . import (attachments as atts, delivery, dnsauth, events, links, mime, routing,
               screening, suppression, trust, webhooks)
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


def _complaint_target(raw: str) -> str | None:
    """the address an abuse report is about, if this message is one."""
    if not raw or "feedback-report" not in raw.lower():
        return None
    for header in ("Original-Rcpt-To", "Removal-Recipient", "Original-Recipient"):
        match = re.search(rf"^{header}:\s*<?([^\s<>]+@[^\s<>]+)>?", raw, re.I | re.M)
        if match:
            return match.group(1).strip().lower()
    return None


def resolve_sender(conn: sqlite3.Connection, tenant_id: str, address_text: str):
    """who is actually sending, and what the header should say.

    ava+billing@ sends as ava@: the mailbox owns the identity, the tag is a header detail
    the recipient can filter on. the api and smtp both come through here so they cannot
    disagree about it.
    """
    def lookup(text: str):
        try:
            return get_address(conn, tenant_id, text)
        except AddressError:
            return None

    found = lookup(address_text)
    if found:
        return found, address_text
    local, _, domain = address_text.partition("@")
    if "+" in local and domain:
        base = f"{local.partition('+')[0]}@{domain}"
        found = lookup(base)
        if found:
            return found, address_text
    return None, address_text


def send(conn: sqlite3.Connection, tenant_id: str, *, sender: str, to: list[str],
         subject: str, text: str, html: str | None = None,
         signature_id: str | None = None, at: str | None = None,
         requires_review: bool = False, idempotency_key: str | None = None,
         cc: list[str] | None = None, bcc: list[str] | None = None,
         in_reply_to: str | None = None, references: list[str] | None = None,
         attachments: list[dict] | None = None) -> dict:
    address, sender = resolve_sender(conn, tenant_id, sender)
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
        references=references, bcc=bcc or [], attachments=attachments or [])
    raw = raw_text.encode("utf-8", "surrogateescape")
    return _commit_outbound(conn, tenant_id, address, to + (cc or []) + (bcc or []), raw,
                            attachments=attachments or [],
                            subject=subject, text=body_text, html=body_html,
                            at=at, requires_review=requires_review,
                            idempotency_key=idempotency_key, from_addr=sender, in_reply_to=in_reply_to,
                            references=references)


def send_raw(conn: sqlite3.Connection, tenant_id: str, *, sender: str,
             recipients: list[str], raw: bytes, source: str = "smtp") -> dict:
    """used by the submission listener: the message already exists, we sign and queue it."""
    address, sender = resolve_sender(conn, tenant_id, sender)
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
        flush_now=False, from_addr=sender,
    )


def _commit_outbound(conn: sqlite3.Connection, tenant_id: str, address, recipients: list[str],
                     raw: bytes, *, subject: str, text: str, html: str | None,
                     at: str | None, requires_review: bool, idempotency_key: str | None,
                     in_reply_to: str | None, references: list[str] | None = None,
                     attachments: list[dict] | None = None,
                     flush_now: bool = True, from_addr: str | None = None) -> dict:
    if not recipients:
        raise SendError("no recipients")

    # cheapest possible refusal: no message is built, no thread is touched, and the
    # caller is told which address is the reason
    suppression.check(conn, tenant_id, recipients)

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
        (mid, tenant_id, thread_id, address.id, "outbound", from_addr or address.address,
         json.dumps(recipients), "[]", subject, text, html,
         message_id, in_reply_to, json.dumps(refs), status,
         json.dumps({"signed": bool(domain)}), "[]", "smtp" if domain else "none",
         signed.decode("utf-8", "surrogateescape"), now()),
    )
    stored_attachments = []
    for item in attachments or []:
        saved = atts.save(conn, tenant_id, filename=item.get("filename"),
                          content_type=item.get("content_type"),
                          data=item.get("data") or b"", message_id=mid)
        stored_attachments.append({"id": saved["id"], "filename": saved["filename"],
                                   "content_type": saved["content_type"], "size": saved["size"]})
    if stored_attachments:
        conn.execute("UPDATE messages SET attachments = ? WHERE id = ?",
                     (json.dumps(stored_attachments), mid))
        conn.commit()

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

    # base+tag@domain is one inbox, and the tag is the only thing that says which signup
    # it was, so it survives as a label instead of being thrown away by the resolver
    subaddresses = {}
    for candidate in recipients:
        local = candidate.partition("@")[0]
        if "+" in local:
            subaddresses[candidate.lower()] = local.partition("+")[2].strip()

    # an ARF report is the receiving host telling us a person pressed "spam". the
    # address it names is the one to stop writing to, and it is worth more than the
    # message that carried it
    complaint = _complaint_target(parsed.get("raw") or payload.get("raw") or "")
    if complaint:
        suppression.add(conn, tenant_id, complaint, reason="complaint",
                        detail="abuse report received", source="arf")

    scored = trust.score(parsed["subject"], parsed["text"], parsed["html"])
    extracted = trust.extract(parsed["subject"], parsed["text"], parsed["html"])
    auth_state = {}
    if check_dkim and raw_bytes:
        verdict = dnsauth.verify_inbound(raw_bytes)
        extracted["dkim"] = {"ok": verdict.ok, "reason": verdict.reason,
                             "domain": verdict.domain, "selector": verdict.selector}
        auth_state["dkim"] = "pass" if verdict.ok else "fail"

    # links are unwrapped offline: a wrapper is a string, and following it for real tells
    # the sender we opened the mail, so that stays an explicit choice at read time
    sender_domain = (parsed["from"] or "").rsplit("@", 1)[-1].strip().strip(">").lower()
    link_list = links.extract(parsed["text"], parsed["html"], sender_domain=sender_domain)
    extracted["links"] = link_list[:25]
    extracted["link_summary"] = links.summarize(link_list)

    # injection is about the body, phishing is about the claim. both are scored here,
    # before an agent is allowed to read a single word of the message
    screened = screening.screen(
        subject=parsed["subject"], text=parsed["text"], html=parsed["html"],
        from_addr=parsed["from"], from_name=parsed.get("from_name") or "",
        reply_to=parsed.get("reply_to") or "", auth=auth_state,
        links=link_list, attachments=payload.get("attachments") or [])
    extracted["screening"] = screened

    final_score = max(scored["score"], screened["score"])
    final_verdict = ("hostile" if final_score >= 0.6 else
                     "suspicious" if final_score >= 0.3 else "clean")
    hold = screened["hold"] or scored["verdict"] == "hostile"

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

        # a distribution alias files the same message on every inbox it names. one copy
        # per mailbox, one thread, because each agent reads its own inbox and none of
        # them should see the other's.
        targets = [storage_id] if storage_id else []
        targets.extend(route.extra_inboxes)

        subaddress = route.subaddress or subaddresses.get(recipient.lower())
        labels = ([subaddress] if subaddress else []) + screened["labels"]

        stored = []
        for target in targets:
            thread_id = resolve_thread(
                conn, tenant_id, in_reply_to=parsed.get("in_reply_to"),
                refs=parsed.get("refs") or [], address_id=target,
                counterparty=parsed["from"], subject=parsed["subject"])

            mid = new_id("msg")
            conn.execute(
                "INSERT INTO messages (id, tenant_id, thread_id, address_id, direction, from_addr,"
                " to_addrs, cc_addrs, subject, text, html, message_id, in_reply_to, refs, status,"
                " trust_score, trust_verdict, extracted, attachments, via, raw, labels, created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (mid, tenant_id, thread_id, target, "inbound", parsed["from"],
                 json.dumps(recipients), json.dumps(parsed["cc"]), parsed["subject"],
                 parsed["text"], parsed["html"], parsed["message_id"], parsed["in_reply_to"],
                 json.dumps(parsed.get("refs") or []),
                 "quarantined" if hold else "received",
                 final_score, final_verdict, json.dumps(extracted),
                 json.dumps(payload.get("attachments", [])), provider,
                 parsed.get("raw"), json.dumps(labels), now()))
            bump_thread(conn, thread_id)
            conn.commit()

            # the bytes land on disk once per message row, so a download never has to
            # parse mime again and a deleted message can take its files with it
            if raw_bytes:
                kept = atts.from_raw(conn, tenant_id, raw_bytes, message_id=mid)
                if kept:
                    conn.execute("UPDATE messages SET attachments = ? WHERE id = ?",
                                 (json.dumps(kept), mid))
                    conn.commit()

            events.emit(conn, tenant_id, "message.received", address_id=target,
                        message_id=mid, thread_id=thread_id,
                        payload={"subject": parsed["subject"], "from": parsed["from"],
                                 "trust": {"score": final_score, "verdict": final_verdict,
                                           "signals": screened["signals"]}})
            webhooks.enqueue(conn, tenant_id, "message.received", {
                "message_id": mid, "thread_id": thread_id, "address_id": target,
                "from": parsed["from"], "to": recipients, "subject": parsed["subject"],
                "text": parsed["text"], "received_at": now(),
                "attachments": [a.get("filename") for a in kept] if raw_bytes else [],
                "trust": {"score": final_score, "verdict": final_verdict,
                          "signals": screened["signals"], "labels": screened["labels"]},
                "extracted": extracted,
            }, message_id=mid)
            stored.append({"message_id": mid, "thread_id": thread_id, "address_id": target,
                           "attachments": len(kept) if raw_bytes else 0})

        results.append({
            **route.to_dict(), "stored": bool(stored),
            "message_id": stored[0]["message_id"] if stored else None,
            "thread_id": stored[0]["thread_id"] if stored else None,
            "address_id": storage_id,
            "copies": stored,
            "matched_address_id": route.address_id,
            "trust": scored, "extracted": extracted,
        })
    return {"results": results}


# --------------------------------------------------------------------------- reading


def messages(conn: sqlite3.Connection, tenant_id: str, *, address_id: str | None = None,
             direction: str | None = None, limit: int = 50, q: str | None = None,
             label: str | None = None, unread: bool | None = None,
             archived: bool | None = False, before: int | None = None,
             thread_id: str | None = None) -> dict:
    """the inbox read, with the filters an agent actually uses.

    `before` is a keyset cursor on the rowid rather than an offset, because an inbox grows
    while you page through it and an offset skips or repeats rows when it does. rowid is
    monotonic per insert; created_at is only second-granular, so it cannot order a burst.
    """
    sql = ("SELECT m.rowid AS cursor, m.id, m.thread_id, m.address_id, m.direction, m.from_addr, m.to_addrs,"
           " m.subject, m.status, m.trust_verdict, m.created_at, m.read_at, m.labels,"
           " m.archived, m.attachments, substr(coalesce(m.text, ''), 1, 200) AS snippet"
           " FROM messages m WHERE m.tenant_id = ?")
    params: list = [tenant_id]
    if address_id:
        sql += " AND m.address_id = ?"
        params.append(address_id)
    if direction:
        sql += " AND m.direction = ?"
        params.append(direction)
    if thread_id:
        sql += " AND m.thread_id = ?"
        params.append(thread_id)
    if unread is True:
        sql += " AND m.read_at IS NULL"
    elif unread is False:
        sql += " AND m.read_at IS NOT NULL"
    if archived is not None:
        sql += " AND m.archived = ?"
        params.append(1 if archived else 0)
    if label:
        sql += " AND EXISTS (SELECT 1 FROM json_each(m.labels) WHERE json_each.value = ?)"
        params.append(label)
    if q:
        like = f"%{q}%"
        sql += (" AND (m.subject LIKE ? OR m.text LIKE ? OR m.from_addr LIKE ?"
                " OR m.to_addrs LIKE ? OR EXISTS (SELECT 1 FROM attachments a"
                " WHERE a.message_id = m.id AND a.text LIKE ?))")
        params.extend([like, like, like, like, like])
    if before:
        sql += " AND m.rowid < ?"
        params.append(int(before))
    sql += " ORDER BY m.rowid DESC LIMIT ?"
    params.append(limit)
    rows = [row_to_dict(r) for r in conn.execute(sql, params).fetchall()]
    for row in rows:
        row["labels"] = json.loads(row.get("labels") or "[]")
        row["attachment_count"] = len(json.loads(row.get("attachments") or "[]"))
        row["attachments"] = json.loads(row.get("attachments") or "[]")
        row["unread"] = row.get("read_at") is None
        row["archived"] = bool(row.get("archived"))
    return {
        "messages": rows,
        "next_before": rows[-1]["cursor"] if len(rows) == limit else None,
        "count": len(rows),
    }


def mark(conn: sqlite3.Connection, tenant_id: str, message_id: str, *,
         read: bool | None = None, archived: bool | None = None,
         add_labels: list[str] | None = None, remove_labels: list[str] | None = None,
         set_labels: list[str] | None = None) -> dict:
    """read state and labels, which is all a mail client really does to a message."""
    row = conn.execute("SELECT * FROM messages WHERE tenant_id = ? AND id = ?",
                       (tenant_id, message_id)).fetchone()
    if not row:
        raise SendError(f"no message {message_id}")
    current = json.loads(row["labels"] or "[]")
    labels = current
    if set_labels is not None:
        labels = [x.strip() for x in set_labels if x and x.strip()]
    for name in add_labels or []:
        name = (name or "").strip()
        if name and name not in labels:
            labels.append(name)
    for name in remove_labels or []:
        labels = [x for x in labels if x != (name or "").strip()]
    labels = labels[:50]

    conn.execute("UPDATE messages SET labels = ?, read_at = ?, archived = ? WHERE id = ?",
                 (json.dumps(labels),
                  now() if (read is True and row["read_at"] is None) else
                  (None if read is False else row["read_at"]),
                  row["archived"] if archived is None else (1 if archived else 0),
                  message_id))
    conn.commit()
    if read is True:
        events.emit(conn, tenant_id, "message.read", address_id=row["address_id"],
                    message_id=message_id, thread_id=row["thread_id"])
    if labels != current:
        events.emit(conn, tenant_id, "message.labelled", address_id=row["address_id"],
                    message_id=message_id, thread_id=row["thread_id"],
                    payload={"labels": labels})
    fresh = conn.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone()
    data = row_to_dict(fresh)
    data["labels"] = json.loads(data["labels"] or "[]")
    data["unread"] = data["read_at"] is None
    data["archived"] = bool(data["archived"])
    return data


def labels(conn: sqlite3.Connection, tenant_id: str, *,
           address_id: str | None = None) -> list[dict]:
    sql = ("SELECT json_each.value AS label, COUNT(*) AS count FROM messages,"
           " json_each(messages.labels) WHERE messages.tenant_id = ?")
    params: list = [tenant_id]
    if address_id:
        sql += " AND messages.address_id = ?"
        params.append(address_id)
    sql += " GROUP BY json_each.value ORDER BY count DESC"
    return [row_to_dict(r) for r in conn.execute(sql, params).fetchall()]


def _count_attachments(conn: sqlite3.Connection, tenant_id: str,
                       address_id: str | None) -> int:
    if address_id:
        row = conn.execute(
            "SELECT COUNT(*) FROM attachments WHERE tenant_id = ? AND message_id IN"
            " (SELECT id FROM messages WHERE tenant_id = ? AND address_id = ?)",
            (tenant_id, tenant_id, address_id)).fetchone()
    else:
        row = conn.execute("SELECT COUNT(*) FROM attachments WHERE tenant_id = ?",
                           (tenant_id,)).fetchone()
    return row[0]


def metrics(conn: sqlite3.Connection, tenant_id: str, *,
            address_id: str | None = None) -> dict:
    where, params = "tenant_id = ?", [tenant_id]
    if address_id:
        where += " AND address_id = ?"
        params.append(address_id)

    def count(sql: str, extra: tuple = ()) -> int:
        return conn.execute(sql, (*params, *extra)).fetchone()[0]

    return {
        "address_id": address_id,
        "received": count(f"SELECT COUNT(*) FROM messages WHERE {where} AND direction = 'inbound'"),
        "sent": count(f"SELECT COUNT(*) FROM messages WHERE {where} AND direction = 'outbound'"),
        "unread": count(f"SELECT COUNT(*) FROM messages WHERE {where} AND read_at IS NULL"
                        " AND direction = 'inbound'"),
        "quarantined": count(f"SELECT COUNT(*) FROM messages WHERE {where}"
                             " AND status = 'quarantined'"),
        "threads": count(f"SELECT COUNT(DISTINCT thread_id) FROM messages WHERE {where}"),
        "attachments": _count_attachments(conn, tenant_id, address_id),
        "queued": count(f"SELECT COUNT(*) FROM send_jobs WHERE {where} AND status = 'queued'"),
        "drafts": count(f"SELECT COUNT(*) FROM drafts WHERE {where} AND status = 'draft'"),
    }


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
