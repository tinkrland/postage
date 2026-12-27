"""delivery: outbound mail we send ourselves.

no relay vendor in the path. we resolve the recipient's mx, open port 25, and hand over
the signed message. what that costs us is honest: our own ip reputation, our own bounce
handling, our own retries — so all three live here, in one place, with a queue that
survives a restart.

two exceptions are allowed and both are explicit:
  * local delivery: a recipient in one of our own zones never touches the network.
  * smarthost: when a host blocks port 25, POSTAGE_SMARTHOST carries it. that is a
    configured escape hatch, not a dependency.
"""
from __future__ import annotations

import json
import os
import smtplib
import sqlite3
import time
from dataclasses import dataclass, field

from . import dnsauth, suppression, tls, dkimauth
from .db import new_id, now, row_to_dict

SMARTHOST = os.environ.get("POSTAGE_SMARTHOST")            # host:port, optional
SMARTHOST_USER = os.environ.get("POSTAGE_SMARTHOST_USER")
SMARTHOST_PASS = os.environ.get("POSTAGE_SMARTHOST_PASS")
SMARTHOST_TLS = os.environ.get("POSTAGE_SMARTHOST_TLS", "starttls")
PORT = int(os.environ.get("POSTAGE_OUTBOUND_PORT", "25"))
TIMEOUT = float(os.environ.get("POSTAGE_SMTP_TIMEOUT", "15"))
MAX_ATTEMPTS = 6
BACKOFF = (60, 300, 900, 3600, 7200, 21600)   # seconds between attempts


@dataclass
class Attempt:
    rcpt: str
    status: str          # delivered | deferred | bounced | local
    detail: str = ""
    mx: str | None = None
    code: int | None = None


@dataclass
class Result:
    message_id: str
    attempts: list[Attempt] = field(default_factory=list)

    @property
    def delivered(self) -> bool:
        return all(a.status in ("delivered", "local") for a in self.attempts)


# --------------------------------------------------------------------------- signing


def sign(conn: sqlite3.Connection, domain: dict, raw: bytes) -> bytes:
    key = dnsauth.active_key(conn, domain["id"])
    if not key:
        return raw
    return dkimauth.sign(
        raw, domain=domain["name"], selector=key["selector"], private_pem=key["private_pem"]
    ).raw


# --------------------------------------------------------------------------- queue


def queue(conn: sqlite3.Connection, tenant_id: str, *, message_id: str,
          send_job_id: str | None, recipients: list[str]) -> list[dict]:
    out = []
    for rcpt in recipients:
        qid = new_id("out")
        conn.execute(
            "INSERT INTO outbound_queue (id, tenant_id, message_id, send_job_id, rcpt, status,"
            " attempts, next_attempt_at, created_at, updated_at)"
            " VALUES (?,?,?,?,?,'queued',0,?,?,?)",
            (qid, tenant_id, message_id, send_job_id, rcpt, now(), now(), now()),
        )
        out.append(row_to_dict(conn.execute(
            "SELECT * FROM outbound_queue WHERE id = ?", (qid,)).fetchone()))
    conn.commit()
    return out


def flush_all(conn: sqlite3.Connection, tenant_id: str, limit: int = 50) -> dict:
    """everything that is due: outbound mail, then the webhooks that report on it.

    one call for cron. an agent that is waiting on a webhook does not care whether the
    message left here or arrived here, only that the queue behind it moved.
    """
    from . import webhooks
    mail = flush(conn, tenant_id, limit=limit)
    hooks = webhooks.deliver_due(conn, tenant_id, limit=limit)
    return {"mail": [r.__dict__ for r in mail], "webhooks": hooks}


def pending(conn: sqlite3.Connection, tenant_id: str, limit: int = 50) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM outbound_queue WHERE tenant_id = ? AND status IN ('queued','deferred')"
        " AND (next_attempt_at IS NULL OR next_attempt_at <= ?) ORDER BY created_at LIMIT ?",
        (tenant_id, now(), limit),
    ).fetchall()
    return [row_to_dict(r) for r in rows]


def _finish(conn: sqlite3.Connection, row: dict, attempt: Attempt) -> None:
    attempts = row["attempts"] + 1
    if attempt.status in ("delivered", "local"):
        status, next_at = "delivered", None
    elif attempt.status == "bounced" or (attempt.code and 500 <= attempt.code < 600):
        # a 5xx is a verdict about the mailbox, so it is remembered as one
        status, next_at = "bounced", None
        if attempt.rcpt:
            suppression.add(conn, row["tenant_id"], attempt.rcpt, reason="hard_bounce",
                            detail=f"{attempt.code or ''} {attempt.detail}".strip(),
                            source="delivery")
    elif attempts >= MAX_ATTEMPTS:
        status, next_at = "bounced", None
    else:
        status = "deferred"
        next_at = time.strftime(
            "%Y-%m-%dT%H:%M:%SZ",
            time.gmtime(time.time() + BACKOFF[min(attempts - 1, len(BACKOFF) - 1)]),
        )
    conn.execute(
        "UPDATE outbound_queue SET status = ?, attempts = ?, next_attempt_at = ?, mx_host = ?,"
        " last_error = ?, updated_at = ? WHERE id = ?",
        (status, attempts, next_at, attempt.mx, attempt.detail[:500], now(), row["id"]),
    )
    conn.commit()


# --------------------------------------------------------------------------- the wire


def _is_local(conn: sqlite3.Connection, address: str) -> bool:
    """local means 'a zone we are authoritative for', including any subdomain of it:
    ava@agents.example.com and ava@example.com are both ours."""
    from .domains import zone_for
    return zone_for(conn, address) is not None


def _deliver_one(conn: sqlite3.Connection, tenant_id: str, row: dict, raw: bytes,
                 mail_from: str) -> Attempt:
    rcpt = row["rcpt"]

    if _is_local(conn, rcpt):
        from . import sending
        sending.ingest(conn, tenant_id, {"raw": raw.decode("utf-8", "surrogateescape")},
                       provider="local")
        return Attempt(rcpt, "local", "delivered inside postage")

    hosts = dnsauth.resolve_mx(rcpt.rsplit("@", 1)[-1])
    if not hosts:
        hosts = [rcpt.rsplit("@", 1)[-1]]   # implicit mx: the a record

    if SMARTHOST:
        host, _, port = SMARTHOST.partition(":")
        try:
            with smtplib.SMTP(host, int(port or 587), timeout=TIMEOUT) as smtp:
                smtp.ehlo()
                if SMARTHOST_TLS == "starttls":
                    smtp.starttls()
                    smtp.ehlo()
                if SMARTHOST_USER:
                    smtp.login(SMARTHOST_USER, SMARTHOST_PASS or "")
                smtp.sendmail(mail_from, [rcpt], raw)
            return Attempt(rcpt, "delivered", "via smarthost", SMARTHOST)
        except smtplib.SMTPResponseException as exc:
            kind = "deferred" if 400 <= exc.smtp_code < 500 else "bounced"
            return Attempt(rcpt, kind, f"{exc.smtp_code} {exc.smtp_error!r}", SMARTHOST, exc.smtp_code)
        except Exception as exc:                     # connection level: retry later
            return Attempt(rcpt, "deferred", f"smarthost: {exc}", SMARTHOST)

    last = Attempt(rcpt, "deferred", "no mx answered")
    for host in hosts:
        try:
            with smtplib.SMTP(host, PORT, timeout=TIMEOUT) as smtp:
                smtp.ehlo(dnsauth.MAIL_HOST)
                if smtp.has_extn("starttls"):
                    try:
                        smtp.starttls(context=tls.client_context())
                        smtp.ehlo(dnsauth.MAIL_HOST)
                    except Exception:
                        # opportunistic means exactly that: a peer that cannot upgrade
                        # still gets the message, and dkim is what proves it was ours
                        pass
                code, _ = smtp.mail(mail_from)
                if code != 250:
                    last = Attempt(rcpt, "deferred", f"mail from refused {code}", host, code)
                    continue
                code, resp = smtp.rcpt(rcpt)
                if code not in (250, 251):
                    last = Attempt(rcpt, "bounced" if code >= 500 else "deferred",
                                   f"rcpt refused {code} {resp!r}", host, code)
                    continue
                code, resp = smtp.data(raw)
                if code == 250:
                    return Attempt(rcpt, "delivered", "accepted", host, code)
                last = Attempt(rcpt, "deferred", f"data refused {code} {resp!r}", host, code)
        except smtplib.SMTPResponseException as exc:
            last = Attempt(rcpt, "bounced" if exc.smtp_code >= 500 else "deferred",
                           f"{exc.smtp_code} {exc.smtp_error!r}", host, exc.smtp_code)
        except Exception as exc:
            last = Attempt(rcpt, "deferred", f"{host}: {exc}", host)
    return last


def flush(conn: sqlite3.Connection, tenant_id: str, limit: int = 50) -> list[Result]:
    """walk the queue once. safe to call from a cron, a worker, or after a send."""
    results: dict[str, Result] = {}
    for row in pending(conn, tenant_id, limit):
        message = row_to_dict(conn.execute(
            "SELECT * FROM messages WHERE id = ?", (row["message_id"],)).fetchone())
        if not message:
            _finish(conn, row, Attempt(row["rcpt"], "bounced", "message row is gone"))
            continue
        raw = (message.get("raw") or "").encode("utf-8", "surrogateescape")
        mail_from = message["from_addr"]
        attempt = _deliver_one(conn, tenant_id, row, raw, mail_from)
        _finish(conn, row, attempt)
        result = results.setdefault(message["id"], Result(message["id"]))
        result.attempts.append(attempt)
        _sync_job(conn, row.get("send_job_id"))
    return list(results.values())


def _sync_job(conn: sqlite3.Connection, job_id: str | None) -> None:
    if not job_id:
        return
    rows = conn.execute(
        "SELECT status FROM outbound_queue WHERE send_job_id = ?", (job_id,)).fetchall()
    if not rows:
        return
    states = [r["status"] for r in rows]
    if all(s == "delivered" for s in states):
        status = "sent"
    elif any(s == "queued" or s == "deferred" for s in states):
        status = "queued"
    else:
        status = "bounced"
    conn.execute(
        "UPDATE send_jobs SET status = ?, attempts = attempts + 1, updated_at = ? WHERE id = ?",
        (status, now(), job_id),
    )
    # the message row is what the mailbox reads; it must not say 'queued' forever
    message_status = {"sent": "sent", "bounced": "bounced"}.get(status, "queued")
    conn.execute(
        "UPDATE messages SET status = ? WHERE id = (SELECT message_id FROM send_jobs WHERE id = ?)",
        (message_status, job_id),
    )
    conn.commit()


def report(conn: sqlite3.Connection, tenant_id: str) -> dict:
    rows = conn.execute(
        "SELECT status, COUNT(*) AS n FROM outbound_queue WHERE tenant_id = ? GROUP BY status",
        (tenant_id,),
    ).fetchall()
    return {r["status"]: r["n"] for r in rows}
