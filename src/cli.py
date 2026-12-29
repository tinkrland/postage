"""the command line. this is the interface: there is no frontend.

every command prints json, because the caller is usually an agent or a script.
`postage serve` is the only long-running one; the rest are one-shot and exit
with a non-zero status on a refusal.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import addresses as addr
from . import attachment_text, delivery, dnsauth, imap, links, suppression
from . import domains as dom
from . import attachments, drafts, events, recipes, routing, sending, tls, webhooks
from .config import SURFACES, ensure_tenant, mint_key
from .db import audit, connect
from .policy import authorize, get_policy, set_policy
from .registrar import for_registrar


def out(value) -> None:
    print(json.dumps(value, indent=2, default=str))


def _ctx(args):
    conn = connect(args.db)
    tenant = ensure_tenant(conn)
    return conn, tenant["tenant_id"]


def _domain(conn, tenant_id, key):
    try:
        return dom.get_domain(conn, tenant_id, key)
    except dom.DomainError as exc:
        raise SystemExit(f"error: {exc}") from exc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="postage", description="email infrastructure for agents")
    p.add_argument("--db", default=None, help="sqlite path (default ~/.postage/postage.db)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="create the database and print the three api keys")
    sub.add_parser("kinds", help="the address taxonomy")
    sub.add_parser("doctor", help="check the install, keys and every domain's auth")

    keys = sub.add_parser("key", help="api keys")
    keys_sub = keys.add_subparsers(dest="key_cmd", required=True)
    km = keys_sub.add_parser("mint")
    km.add_argument("surface", choices=list(SURFACES))
    km.add_argument("--label")

    serve = sub.add_parser("serve", help="run the whole thing: api, smtp, imap, dns")
    serve.add_argument("--port", type=int, default=4319, help="http api port")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--smtp-port", type=int, default=25)
    serve.add_argument("--submission-port", type=int, default=587)
    serve.add_argument("--imap-port", type=int, default=143)
    serve.add_argument("--dns-port", type=int, default=53)
    serve.add_argument("--no-smtp", action="store_true")
    serve.add_argument("--no-imap", action="store_true")
    serve.add_argument("--no-dns", action="store_true")

    imap_cmd = sub.add_parser("imap", help="the imap listener on its own")
    imap_cmd.add_argument("--port", type=int, default=143)
    imap_cmd.add_argument("--host", default="0.0.0.0")

    smtp = sub.add_parser("smtp", help="the mail server on its own")
    smtp.add_argument("mode", choices=["inbound", "submission"])
    smtp.add_argument("--port", type=int)
    smtp.add_argument("--host", default="0.0.0.0")
    smtp.add_argument("--check-dkim", action="store_true", help="verify dkim against dns on arrival")

    dnsp = sub.add_parser("dns-serve", help="the authoritative dns server on its own")
    dnsp.add_argument("--port", type=int, default=53)
    dnsp.add_argument("--host", default="0.0.0.0")

    queue = sub.add_parser("queue", help="outbound delivery queue")
    queue.add_argument("queue_cmd", choices=["flush", "status", "drain"])

    tls_parser = sub.add_parser("tls", help="the starttls certificate")
    tls_parser.add_argument("tls_cmd", choices=["init", "show"])
    tls_parser.add_argument("--host", default=dnsauth.MAIL_HOST)
    tls_parser.add_argument("--days", type=int, default=365)
    tls_parser.add_argument("--force", action="store_true")

    hook = sub.add_parser("webhook", help="inbound mail pushed to a url")
    hook.add_argument("webhook_cmd",
                      choices=["add", "list", "test", "deliveries", "flush", "disable"])
    hook.add_argument("--url")
    hook.add_argument("--events", help="comma separated; default message.received")
    hook.add_argument("--label")
    hook.add_argument("--endpoint-id")
    hook.add_argument("--limit", type=int, default=50)

    message = sub.add_parser("message", help="one message: read it, label it, release it")
    message.add_argument("message_cmd",
                         choices=["list", "show", "mark", "label", "links", "screen", "release",
                              "reject"])
    message.add_argument("message_id", nargs="?")
    message.add_argument("--inbox")
    message.add_argument("--q", help="search subject, body and senders")
    message.add_argument("--label")
    message.add_argument("--expand", action="store_true",
                         help="with links: follow the chain for real, which tells the sender")
    message.add_argument("--unread", action="store_true")
    message.add_argument("--archived", action="store_true")
    message.add_argument("--before", help="keyset cursor from a previous page")
    message.add_argument("--read", dest="read_flag", action="store_true")
    message.add_argument("--limit", type=int, default=50)

    draft = sub.add_parser("draft", help="compose now, send later")
    draft.add_argument("draft_cmd", choices=["new", "list", "show", "send", "discard"])
    draft.add_argument("draft_id", nargs="?")
    draft.add_argument("--from", dest="from_addr")
    draft.add_argument("--to", action="append")
    draft.add_argument("--cc", action="append")
    draft.add_argument("--bcc", action="append")
    draft.add_argument("--subject", default="")
    draft.add_argument("--text", default="")
    draft.add_argument("--html")
    draft.add_argument("--in-reply-to")
    draft.add_argument("--at", help="schedule the send")
    draft.add_argument("--attachment", action="append", help="attachment id")
    draft.add_argument("--review", action="store_true")

    attachment = sub.add_parser("attachment", help="files on a message")
    attachment.add_argument("attachment_cmd", choices=["add", "get", "list", "text"])

    supp = sub.add_parser("suppression", help="addresses we must not write to again")
    supp.add_argument("suppression_cmd", choices=["list", "add", "rm"])
    supp.add_argument("address", nargs="?")
    supp.add_argument("--reason", choices=["hard_bounce", "complaint", "manual"],
                      default="manual")
    attachment.add_argument("attachment_id", nargs="?")
    attachment.add_argument("--expand", action="store_true")
    attachment.add_argument("--file", help="path to upload")
    attachment.add_argument("--message-id")

    events_parser = sub.add_parser("events", help="poll what happened since a cursor")
    events_parser.add_argument("--after", type=int, default=0)
    events_parser.add_argument("--inbox")
    events_parser.add_argument("--limit", type=int, default=100)

    metrics_parser = sub.add_parser("metrics", help="counts for an inbox or the tenant")
    metrics_parser.add_argument("--inbox")

    threads_parser = sub.add_parser("threads", help="conversations, newest first")
    threads_parser.add_argument("--address")
    threads_parser.add_argument("--limit", type=int, default=50)

    pw = sub.add_parser("password", help="smtp credentials for an inbox")
    pwsub = pw.add_subparsers(dest="password_cmd", required=True)
    pwn = pwsub.add_parser("new")
    pwn.add_argument("address")
    pwn.add_argument("--label")
    pwsub.add_parser("list").add_argument("address")
    pwr = pwsub.add_parser("revoke")
    pwr.add_argument("password_id")

    sub.add_parser("infra", help="what is running, and what it is holding")

    domain = sub.add_parser("domain", help="buy, attach, provision")
    dsub = domain.add_subparsers(dest="domain_cmd", required=True)
    ds = dsub.add_parser("search")
    ds.add_argument("names", nargs="+")
    ds.add_argument("--registrar", default="spaceship")
    da = dsub.add_parser("add")
    da.add_argument("name")
    da.add_argument("--registrar", default="spaceship")
    da.add_argument("--dns-provider")
    da.add_argument("--mode", default="managed", choices=["managed", "forward_only", "byo_dns"])
    da.add_argument("--agent-subdomain", default="agents")
    da.add_argument("--years", type=int, default=1)
    da.add_argument("--attach", action="store_true", help="the domain is already owned")
    dsub.add_parser("list")
    dsh = dsub.add_parser("show")
    dsh.add_argument("key")
    dpl = dsub.add_parser("plan")
    dpl.add_argument("key")
    dpl.add_argument("recipe", choices=list(recipes.RECIPES))
    dpl.add_argument("--google-user")
    dpr = dsub.add_parser("provision")
    dpr.add_argument("key")
    dpr.add_argument("recipe", choices=list(recipes.RECIPES))
    dpr.add_argument("--google-user")
    dhand = dsub.add_parser("handoff")
    dhand.add_argument("key")
    dhand.add_argument("--complete", action="store_true")
    dhand.add_argument("--nameservers")

    dns = sub.add_parser("dns", help="records and the scope that limits them")
    nsub = dns.add_subparsers(dest="dns_cmd", required=True)
    nr = nsub.add_parser("records")
    nr.add_argument("key")
    na = nsub.add_parser("add")
    na.add_argument("key")
    na.add_argument("--name", required=True)
    na.add_argument("--type", required=True)
    na.add_argument("--value", required=True)
    na.add_argument("--ttl", type=int, default=3600)
    nrot = nsub.add_parser("rotate-dkim", help="new selector; the old one stays published")
    nrot.add_argument("key")
    nrot.add_argument("--selector")
    npol = nsub.add_parser("policy", help="dmarc policy, mta-sts policy text")
    npol.add_argument("key")
    npol.add_argument("--dmarc", choices=["none", "quarantine", "reject"])
    npol.add_argument("--pct", type=int)
    npol.add_argument("--rua")
    npol.add_argument("--show", action="store_true")
    nsc = nsub.add_parser("scope")
    nsc.add_argument("key")
    nsc.add_argument("--types")
    nsc.add_argument("--names")
    nsc.add_argument("--apex", action="store_true")
    nsc.add_argument("--max-ttl", type=int)
    nsc.add_argument("--off", action="store_true")
    nc = nsub.add_parser("check")
    nc.add_argument("key")
    nc.add_argument("--name", required=True)
    nc.add_argument("--type", default="TXT")
    nv = nsub.add_parser("verify")
    nv.add_argument("key")
    nd = nsub.add_parser("delete")
    nd.add_argument("key")
    nd.add_argument("record_id")

    inbox = sub.add_parser("inbox", help="true inboxes")
    isub = inbox.add_subparsers(dest="inbox_cmd", required=True)
    inew = isub.add_parser("new")
    inew.add_argument("--agent", required=True)
    inew.add_argument("--domain", required=True)
    inew.add_argument("--local")
    inew.add_argument("--label")
    isub.add_parser("list")

    alias = sub.add_parser("alias", help="inbox aliases")
    asub = alias.add_subparsers(dest="alias_cmd", required=True)
    anew = asub.add_parser("new")
    anew.add_argument("inbox")
    anew.add_argument("local_part")
    afan = asub.add_parser("fanout", help="also deliver this alias to another inbox")
    afan.add_argument("alias")
    afan.add_argument("inbox")
    afan_rm = asub.add_parser("fanout-rm")
    afan_rm.add_argument("alias")
    afan_rm.add_argument("inbox")

    sendas = sub.add_parser("send-as", help="who may put which address in MAIL FROM")
    sasub = sendas.add_subparsers(dest="send_as_cmd", required=True)
    sal = sasub.add_parser("list")
    sal.add_argument("inbox")
    saa = sasub.add_parser("add")
    saa.add_argument("inbox")
    saa.add_argument("address")
    sar = sasub.add_parser("rm")
    sar.add_argument("inbox")
    sar.add_argument("address")

    smtp_setup = sub.add_parser("smtp-setup", help="the submission block for one inbox")
    smtp_setup.add_argument("inbox")
    smtp_setup.add_argument("--password", action="store_true",
                            help="issue a fresh app password and print it")

    relay = sub.add_parser("relay", help="revocable public front doors")
    rsub = relay.add_subparsers(dest="relay_cmd", required=True)
    rnew = rsub.add_parser("new")
    rnew.add_argument("inbox")
    rnew.add_argument("local_part")
    rnew.add_argument("--purpose")

    mask = sub.add_parser("mask", help="per-use addresses hiding a destination")
    msub = mask.add_subparsers(dest="mask_cmd", required=True)
    mnew = msub.add_parser("new")
    mnew.add_argument("destination")
    mnew.add_argument("--label")

    temp = sub.add_parser("temp", help="disposable mailboxes")
    tsub = temp.add_subparsers(dest="temp_cmd", required=True)
    tnew = tsub.add_parser("new")
    tnew.add_argument("--ttl", type=int, default=60, help="minutes")
    tsub.add_parser("list")
    tp = tsub.add_parser("promote")
    tp.add_argument("key")
    tp.add_argument("--agent")
    tsub.add_parser("gc")

    address = sub.add_parser("address", help="any address by id or full address")
    adsub = address.add_subparsers(dest="address_cmd", required=True)
    adl = adsub.add_parser("list")
    adl.add_argument("--kind", choices=list(addr.KINDS))
    adg = adsub.add_parser("show")
    adg.add_argument("key")
    adr = adsub.add_parser("rename", help="move an inbox; the old address becomes an alias")
    adr.add_argument("address")
    adr.add_argument("local_part")
    ado = adsub.add_parser("status")
    ado.add_argument("key")
    ado.add_argument("status", choices=["active", "paused", "disabled"])

    ca = sub.add_parser("catchall", help="domain or subdomain policy for unmatched mail")
    casub = ca.add_subparsers(dest="catchall_cmd", required=True)
    cas = casub.add_parser("set")
    cas.add_argument("domain")
    cas.add_argument("--target", required=True)
    cas.add_argument("--action", default="forward",
                     choices=["forward", "relay_to_inbox", "temp", "drop"])
    cas.add_argument("--scope", default="domain", choices=["domain", "subdomain"])
    cas.add_argument("--subdomain")
    cash = casub.add_parser("show")
    cash.add_argument("domain")
    cao = casub.add_parser("off")
    cao.add_argument("domain")

    fwd = sub.add_parser("forward", help="forward matched mail somewhere else")
    fsub = fwd.add_subparsers(dest="forward_cmd", required=True)
    fa = fsub.add_parser("add")
    fa.add_argument("--domain")
    fa.add_argument("--address-id")
    fa.add_argument("--target", required=True)
    fa.add_argument("--target-kind", default="external_email")

    sig = sub.add_parser("sig", help="signatures")
    ssub = sig.add_subparsers(dest="sig_cmd", required=True)
    snew = ssub.add_parser("new")
    snew.add_argument("--name", default="default")
    snew.add_argument("--html", required=True)
    snew.add_argument("--agent")
    snew.add_argument("--default", action="store_true")

    send = sub.add_parser("send", help="send or schedule a message")
    snd = send.add_subparsers(dest="send_cmd", required=True)
    sndm = snd.add_parser("message")
    sndm.add_argument("--from", dest="sender", required=True)
    sndm.add_argument("--to", required=True)
    sndm.add_argument("--subject", required=True)
    sndm.add_argument("--text", default="")
    sndm.add_argument("--html", default="")
    sndm.add_argument("--at", help="ISO timestamp to schedule")
    sndm.add_argument("--review", action="store_true")
    sndm.add_argument("--signature")
    sndm.add_argument("--idempotency-key")
    snda = snd.add_parser("approve")
    snda.add_argument("job_id")

    msgs = sub.add_parser("messages", help="what arrived and what left")
    msgs.add_argument("--address")
    msgs.add_argument("--limit", type=int, default=25)
    th = sub.add_parser("thread")
    th.add_argument("thread_id")

    route = sub.add_parser("route", help="dry-run: where would mail to this address go")
    route.add_argument("address")

    ing = sub.add_parser("ingest", help="file an inbound message from a webhook payload on stdin")
    ing.add_argument("--provider", default="cli")

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    conn, tenant_id = _ctx(args)

    if args.cmd == "init":
        out({"tenant_id": tenant_id, "keys": ensure_tenant(conn)["keys"],
             "kinds": list(addr.KINDS), "recipes": list(recipes.RECIPES)})
        return 0

    if args.cmd == "kinds":
        out({"kinds": addr.KINDS,
             "not_addresses": {
                 "catch_all": "domain or subdomain policy for mail that matched no address",
                 "forward_rule": "where matched mail is copied, applied after resolution",
             }})
        return 0

    if args.cmd == "key":
        out(mint_key(conn, tenant_id, args.surface, args.label))
        return 0

    if args.cmd == "serve":
        return _serve(conn, tenant_id, args)

    if args.cmd == "smtp":
        return _smtp(conn, tenant_id, args)

    if args.cmd == "dns-serve":
        return _dns(conn, args)

    if args.cmd == "imap":
        import asyncio as _asyncio

        async def main():
            server = await imap.serve(conn, tenant_id, host=args.host, port=args.port)
            print(f"postage imap on {args.host}:{server.sockets[0].getsockname()[1]}",
                  file=sys.stderr)
            async with server:
                await server.serve_forever()

        _asyncio.run(main())
        return 0

    if args.cmd == "queue":
        if args.queue_cmd == "flush":
            results = delivery.flush(conn, tenant_id)
            out({"flushed": len(results),
                 "results": [{"message_id": r.message_id, "delivered": r.delivered,
                              "attempts": [a.__dict__ for a in r.attempts]} for r in results]})
        elif args.queue_cmd == "drain":
            out(delivery.flush_all(conn, tenant_id))
        else:
            out(delivery.report(conn, tenant_id))
        return 0

    if args.cmd == "tls":
        if args.tls_cmd == "init":
            out(tls.generate(args.host, days=args.days, force=args.force))
        else:
            out(tls.describe())
        return 0

    if args.cmd == "webhook":
        if args.webhook_cmd == "add":
            out(webhooks.add_endpoint(conn, tenant_id, url=args.url,
                                      events=(args.events or "message.received").split(","),
                                      label=args.label))
        elif args.webhook_cmd == "list":
            out({"webhooks": webhooks.list_endpoints(conn, tenant_id)})
        elif args.webhook_cmd == "test":
            out(webhooks.send_test(conn, tenant_id, args.endpoint_id))
        elif args.webhook_cmd == "deliveries":
            out({"deliveries": webhooks.deliveries(conn, tenant_id,
                                                   endpoint_id=args.endpoint_id,
                                                   limit=args.limit)})
        elif args.webhook_cmd == "flush":
            out(webhooks.deliver_due(conn, tenant_id))
        else:
            out(webhooks.disable(conn, tenant_id, args.endpoint_id))
        return 0

    if args.cmd == "message":
        if args.message_cmd == "list":
            address_id = addr.get(conn, tenant_id, args.inbox).id if args.inbox else None
            out(sending.messages(conn, tenant_id, address_id=address_id, q=args.q,
                                 label=args.label, unread=True if args.unread else None,
                                 archived=True if args.archived else False,
                                 before=args.before, limit=args.limit))
        elif args.message_cmd == "show":
            row = conn.execute("SELECT * FROM messages WHERE tenant_id = ? AND id = ?",
                               (tenant_id, args.message_id)).fetchone()
            if not row:
                raise SystemExit("error: no such message")
            data = dict(row)
            data["attachments"] = attachments.for_message(conn, tenant_id, args.message_id)
            out(data)
        elif args.message_cmd == "mark":
            out(sending.mark(conn, tenant_id, args.message_id,
                             read=True if args.read_flag else None,
                             archived=True if args.archived else None))
        elif args.message_cmd == "label":
            if not args.label:
                raise SystemExit("error: --label is required")
            out(sending.mark(conn, tenant_id, args.message_id, add_labels=[args.label]))
        elif args.message_cmd == "links":
            row = conn.execute("SELECT * FROM messages WHERE tenant_id = ? AND id = ?",
                               (tenant_id, args.message_id)).fetchone()
            if not row:
                raise SystemExit(f"error: no message {args.message_id}")
            extracted = json.loads(row["extracted"] or "{}")
            found = extracted.get("links") or links.extract(
                row["text"] or "", row["html"] or "",
                sender_domain=(row["from_addr"] or "").rsplit("@", 1)[-1])
            if args.expand:
                found = [{**link, "expanded": links.expand(link["clean"] or link["url"])}
                         for link in found]
            out({"message_id": args.message_id, "links": found,
                 "summary": links.summarize(found), "expanded": bool(args.expand)})
        elif args.message_cmd == "screen":
            row = conn.execute("SELECT * FROM messages WHERE tenant_id = ? AND id = ?",
                               (tenant_id, args.message_id)).fetchone()
            if not row:
                raise SystemExit(f"error: no message {args.message_id}")
            extracted = json.loads(row["extracted"] or "{}")
            screened = extracted.get("screening")
            if not screened:
                raise SystemExit("error: this message was stored before screening ran")
            out({"message_id": args.message_id, "status": row["status"],
                 "trust_score": row["trust_score"], "trust_verdict": row["trust_verdict"],
                 "held": row["status"] == "quarantined", **screened})
        elif args.message_cmd == "release":
            conn.execute("UPDATE messages SET status = 'received' WHERE tenant_id = ? AND id = ?",
                         (tenant_id, args.message_id))
            conn.commit()
            events.emit(conn, tenant_id, "message.released", message_id=args.message_id)
            out({"message_id": args.message_id, "status": "received"})
        else:
            conn.execute("UPDATE messages SET status = 'rejected' WHERE tenant_id = ? AND id = ?",
                         (tenant_id, args.message_id))
            conn.commit()
            events.emit(conn, tenant_id, "message.rejected", message_id=args.message_id)
            out({"message_id": args.message_id, "status": "rejected"})
        return 0

    if args.cmd == "draft":
        if args.draft_cmd == "new":
            address = addr.get(conn, tenant_id, args.from_addr or "")
            created = drafts.create(conn, tenant_id, address_id=address.id, to=args.to,
                                    cc=args.cc, bcc=args.bcc, subject=args.subject,
                                    text=args.text, html=args.html,
                                    in_reply_to=args.in_reply_to, scheduled_at=args.at,
                                    attachment_ids=args.attachment)
            events.emit(conn, tenant_id, "draft.created", address_id=address.id,
                        payload={"draft_id": created["id"]})
            out(created)
        elif args.draft_cmd == "list":
            out({"drafts": drafts.list_drafts(conn, tenant_id, limit=50)})
        elif args.draft_cmd == "show":
            out(drafts.get(conn, tenant_id, args.draft_id))
        elif args.draft_cmd == "send":
            out(drafts.send(conn, tenant_id, args.draft_id, requires_review=args.review))
        else:
            out(drafts.discard(conn, tenant_id, args.draft_id))
        return 0

    if args.cmd == "suppression":
        if args.suppression_cmd == "list":
            rows = suppression.listing(conn, tenant_id)
            out({"suppressions": rows, "count": len(rows)})
        elif not args.address:
            raise SystemExit("error: an address is required")
        elif args.suppression_cmd == "add":
            out(suppression.add(conn, tenant_id, args.address, reason=args.reason,
                                source="cli"))
        else:
            out(suppression.remove(conn, tenant_id, args.address))

    if args.cmd == "attachment":
        if args.attachment_cmd == "add":
            data = open(args.file, "rb").read()
            out(attachments.save(conn, tenant_id, filename=os.path.basename(args.file),
                                 content_type=None, data=data))
        elif args.attachment_cmd == "list":
            out({"attachments": attachments.for_message(conn, tenant_id, args.message_id)})
        else:
            row, data = attachments.read(conn, tenant_id, args.attachment_id)
            print(f"{row['filename']} {row['content_type']} {len(data)} bytes",
                  file=sys.stderr)
            out(row)
        return 0

    if args.cmd == "events":
        address_id = addr.get(conn, tenant_id, args.inbox).id if args.inbox else None
        out(events.since(conn, tenant_id, after=args.after, address_id=address_id,
                         limit=args.limit))
        return 0

    if args.cmd == "metrics":
        address_id = addr.get(conn, tenant_id, args.inbox).id if args.inbox else None
        out(sending.metrics(conn, tenant_id, address_id=address_id))
        return 0

    if args.cmd == "threads":
        out({"threads": sending.threads(conn, tenant_id, address_id=args.address,
                                        limit=args.limit)})
        return 0

    if args.cmd == "password":
        if args.password_cmd == "new":
            out(addr.issue_password(conn, tenant_id,
                                    addr.get(conn, tenant_id, args.address).id, args.label))
        elif args.password_cmd == "list":
            a = addr.get(conn, tenant_id, args.address)
            out({"address": a.address, "passwords": addr.passwords(conn, tenant_id, a.id)})
        else:
            out(addr.revoke_password(conn, tenant_id, args.password_id))
        return 0

    if args.cmd == "infra":
        owned = addr.list_addresses(conn, tenant_id)
        out({
            "smtp": {"inbound": 25, "submission": 587, "hostname": dnsauth.MAIL_HOST},
            "imap": {"port": 143, "starttls": True, "login": "app password, not the api key"},
            "dns": {"authority": "postage", "nameservers": list(dnsauth.NS_NAMES),
                    "public_ip": dnsauth.PUBLIC_IP},
            "outbound": {"mode": "smarthost" if delivery.SMARTHOST else "direct",
                         "queue": delivery.report(conn, tenant_id)},
            "counts": {k: sum(1 for a in owned if a.kind == k)
                       for k in ("inbox", "alias", "relay", "masked", "temp")},
            "domains": [{"name": d["name"], "health": dom.health(conn, d["id"])}
                        for d in dom.list_domains(conn, tenant_id)],
        })
        return 0

    if args.cmd == "doctor":
        domains = conn.execute("SELECT * FROM domains WHERE tenant_id = ?", (tenant_id,)).fetchall()
        report = []
        for d in domains:
            domain = dict(d)
            report.append({"domain": domain["name"], "mode": domain["mode"],
                           "status": domain["status"], "authority": "postage",
                           "dns_control": bool(domain["dns_control"]),
                           "zone": dnsauth.verify_zone(conn, domain),
                           "health": dom.health(conn, domain["id"])})
        out({"tenant_id": tenant_id, "domains": report,
             "addresses": len(addr.list_addresses(conn, tenant_id)),
             "keys": len(conn.execute("SELECT 1 FROM api_keys WHERE tenant_id = ?",
                                      (tenant_id,)).fetchall())})
        return 0

    # ------------------------------------------------------------- domain
    if args.cmd == "domain":
        if args.domain_cmd == "search":
            adapter = for_registrar(args.registrar, None)
            out({"registrar": adapter.kind, "mode": "live" if adapter.live else "simulate",
                 "results": adapter.check(args.names)})
            return 0
        if args.domain_cmd == "add":
            domain = dom.add_domain(conn, tenant_id, name=args.name, registrar=args.registrar,
                                    dns_provider=args.dns_provider, mode=args.mode,
                                    agent_subdomain=args.agent_subdomain,
                                    status="active" if args.attach else "pending")
            result = {"domain": dom.serialize(conn, domain)}
            if not args.attach:
                adapter = for_registrar(args.registrar, None)
                registration = adapter.register(args.name, years=args.years)
                if registration.get("mode") == "simulate":
                    dom.mark_registered(conn, domain["id"], years=args.years)
                result["registration"] = registration
                result["domain"] = dom.serialize(conn, _domain(conn, tenant_id, domain["id"]))
            audit(conn, tenant_id, "domain.add", actor="cli", target=args.name)
            out(result)
            return 0
        if args.domain_cmd == "list":
            rows = conn.execute("SELECT * FROM domains WHERE tenant_id = ? ORDER BY created_at",
                                (tenant_id,)).fetchall()
            out({"domains": [dom.serialize(conn, dict(r)) for r in rows]})
            return 0
        if args.domain_cmd == "show":
            domain = _domain(conn, tenant_id, args.key)
            out({"domain": dom.serialize(conn, domain), "records": dom.records(conn, domain["id"])})
            return 0
        if args.domain_cmd == "plan":
            out(recipes.plan(conn, _domain(conn, tenant_id, args.key), args.recipe,
                             google_user=args.google_user))
            return 0
        if args.domain_cmd == "provision":
            domain = _domain(conn, tenant_id, args.key)
            try:
                result = recipes.apply(conn, tenant_id, domain, args.recipe,
                                       google_user=args.google_user)
            except recipes.RecipeError as exc:
                raise SystemExit(f"error: {exc}") from exc
            out(result)
            return 0
        if args.domain_cmd == "handoff":
            domain = _domain(conn, tenant_id, args.key)
            if args.complete:
                out({"domain": dom.serialize(conn, dom.mark_registered(
                    conn, domain["id"],
                    nameservers=(args.nameservers or "").split(",") if args.nameservers else []))})
            else:
                from .registrar import handoff_task
                out({"task": handoff_task(domain["name"])})
            return 0

    # ---------------------------------------------------------------- dns
    if args.cmd == "dns":
        domain = _domain(conn, tenant_id, args.key)
        if args.dns_cmd == "records":
            out({"domain": domain["name"], "records": dom.records(conn, domain["id"]),
                 "policy": get_policy(conn, domain["id"])})
            return 0
        if args.dns_cmd == "scope":
            if args.off:
                conn.execute("UPDATE domains SET dns_control = 0, updated_at = ? WHERE id = ?",
                             (dom.now(), domain["id"]))
                conn.commit()
                out({"domain": domain["name"], "dns_control": False})
                return 0
            patch = {}
            if args.types:
                patch["allowed_types"] = [t.strip().upper() for t in args.types.split(",")]
            if args.names:
                patch["allowed_names"] = [n.strip() for n in args.names.split(",")]
            if args.apex:
                patch["allow_apex"] = True
            if args.max_ttl:
                patch["max_ttl"] = args.max_ttl
            conn.execute("UPDATE domains SET dns_control = 1, updated_at = ? WHERE id = ?",
                         (dom.now(), domain["id"]))
            conn.commit()
            try:
                out({"domain": domain["name"], "dns_control": True,
                     "policy": set_policy(conn, domain["id"], patch)})
            except ValueError as exc:
                raise SystemExit(f"error: {exc}") from exc
            return 0
        if args.dns_cmd == "check":
            record = {"name": args.name, "type": args.type.upper(), "ttl": 3600}
            decision = authorize(get_policy(conn, domain["id"]), domain, record)
            out({"dry_run": True, **decision.to_dict()})
            return 0
        if args.dns_cmd == "add":
            record = {"name": args.name, "type": args.type.upper(), "value": args.value,
                      "ttl": args.ttl, "purpose": "custom"}
            existing = conn.execute(
                "SELECT * FROM dns_records WHERE domain_id = ? AND name = ? AND type = ?",
                (domain["id"], record["name"], record["type"])).fetchone()
            decision = authorize(get_policy(conn, domain["id"]), domain, record,
                                 existing=dict(existing) if existing else None)
            if not decision.allowed:
                out({"refused": decision.to_dict()})
                return 2
            stored = dom.write_records(conn, domain, [{**record, "source": "api"}])
            out({"written": stored, "served_by": "postage",
                 "health": dom.refresh_health(conn, domain)})
            return 0
        if args.dns_cmd == "rotate-dkim":
            out(dnsauth.rotate_dkim(conn, domain, args.selector))
            return 0
        if args.dns_cmd == "policy":
            if args.dmarc or args.pct is not None or args.rua:
                out(dnsauth.set_dmarc_policy(conn, domain, policy=args.dmarc,
                                             pct=args.pct, rua=args.rua))
                domain = _domain(conn, tenant_id, args.key)   # the row changed underneath us
            out({"domain": domain["name"], "dmarc": dnsauth.dmarc_record(domain),
                 "mta_sts": dnsauth.mta_sts_policy(domain)})
            return 0
        if args.dns_cmd == "verify":
            report = dnsauth.verify_zone(conn, domain)
            dom.refresh_health(conn, domain)
            out({"domain": domain["name"], "verification": report, "served_by": "postage"})
            return 0
        if args.dns_cmd == "delete":
            row = conn.execute("SELECT * FROM dns_records WHERE id = ? AND domain_id = ?",
                               (args.record_id, domain["id"])).fetchone()
            if not row:
                raise SystemExit("error: no such record")
            decision = authorize(get_policy(conn, domain["id"]), domain, {}, existing=dict(row))
            if not decision.allowed:
                out({"refused": decision.to_dict()})
                return 2
            conn.execute("DELETE FROM dns_records WHERE id = ?", (args.record_id,))
            conn.commit()
            out({"deleted": args.record_id, "served_by": "postage"})
            return 0

    # -------------------------------------------------------------- inbox
    if args.cmd == "inbox":
        if args.inbox_cmd == "list":
            out({"inboxes": [a.to_dict() for a in addr.list_addresses(conn, tenant_id, "inbox")]})
            return 0
        domain = _domain(conn, tenant_id, args.domain)
        mail_domain = (f"{domain['agent_subdomain']}.{domain['name']}"
                       if domain["agent_subdomain"] else domain["name"])
        local = args.local or addr.suggest_local_part(conn, tenant_id, args.agent, mail_domain)
        try:
            inbox = addr.create_inbox(conn, tenant_id, domain=mail_domain, local_part=local,
                                      agent_ref=args.agent, label=args.label,
                                      domain_id=domain["id"])
        except addr.AddressError as exc:
            raise SystemExit(f"error: {exc}") from exc
        out({"inbox": inbox.to_dict()})
        return 0

    if args.cmd == "alias":
        if args.alias_cmd == "fanout":
            try:
                out(addr.add_alias_target(conn, tenant_id,
                                          alias_id=addr.get(conn, tenant_id, args.alias).id,
                                          address_id=addr.get(conn, tenant_id, args.inbox).id))
            except addr.AddressError as exc:
                raise SystemExit(f"error: {exc}") from exc
            return 0
        if args.alias_cmd == "fanout-rm":
            out(addr.remove_alias_target(conn, tenant_id,
                                         alias_id=addr.get(conn, tenant_id, args.alias).id,
                                         address_id=addr.get(conn, tenant_id, args.inbox).id))
            return 0
        try:
            alias = addr.add_alias(conn, tenant_id, inbox_id=args.inbox, local_part=args.local_part)
        except addr.AddressError as exc:
            raise SystemExit(f"error: {exc}") from exc
        out({"alias": alias.to_dict(),
             "delivers_to": addr.get(conn, tenant_id, alias.parent_id).address,
             "note": "an alias has no storage and cannot send"})
        return 0

    if args.cmd == "send-as":
        try:
            if args.send_as_cmd == "list":
                out({"inbox": args.inbox,
                     "send_as": addr.send_as_list(conn, tenant_id, args.inbox)})
            elif args.send_as_cmd == "add":
                out(addr.grant_send_as(conn, tenant_id, args.inbox, args.address))
            else:
                out(addr.revoke_send_as(conn, tenant_id, args.inbox, args.address))
        except addr.AddressError as exc:
            raise SystemExit(f"error: {exc}") from exc
        return 0

    if args.cmd == "smtp-setup":
        try:
            address = addr.get(conn, tenant_id, args.inbox)
        except addr.AddressError as exc:
            raise SystemExit(f"error: {exc}") from exc
        if address.kind != "inbox":
            raise SystemExit(f"error: an {address.kind} does not authenticate or send; "
                             "it is receive-only by design")
        block = {
            "inbox": address.address,
            "smtp": {"host": dnsauth.MAIL_HOST, "port": 587, "starttls": "required",
                     "username": address.address},
            "imap": {"host": dnsauth.MAIL_HOST, "port": 143, "starttls": "required",
                     "username": address.address},
            "send_as": addr.send_as_list(conn, tenant_id, address.address),
        }
        if args.password:
            block["smtp"]["password"] = addr.issue_password(
                conn, tenant_id, address.id, label="smtp-setup")["password"]
        else:
            block["smtp"]["password"] = "run with --password to issue one"
        out(block)
        return 0

    if args.cmd == "relay":
        try:
            relay = addr.add_relay(conn, tenant_id, inbox_id=args.inbox,
                                   local_part=args.local_part, purpose=args.purpose)
        except addr.AddressError as exc:
            raise SystemExit(f"error: {exc}") from exc
        out({"relay": relay.to_dict(),
             "delivers_to": addr.get(conn, tenant_id, relay.parent_id).address,
             "note": "switch this off later and the inbox keeps its address and history"})
        return 0

    if args.cmd == "mask":
        try:
            masked = addr.create_masked(conn, tenant_id, destination=args.destination, label=args.label)
        except addr.AddressError as exc:
            raise SystemExit(f"error: {exc}") from exc
        out({"masked": masked.to_dict()})
        return 0

    if args.cmd == "temp":
        if args.temp_cmd == "new":
            out({"temp": addr.create_temp(conn, tenant_id, ttl_minutes=args.ttl).to_dict()})
            return 0
        if args.temp_cmd == "list":
            out({"temps": [a.to_dict() for a in addr.list_addresses(conn, tenant_id, "temp")]})
            return 0
        if args.temp_cmd == "promote":
            try:
                out({"inbox": addr.promote_temp(conn, tenant_id, args.key, agent_ref=args.agent).to_dict()})
            except addr.AddressError as exc:
                raise SystemExit(f"error: {exc}") from exc
            return 0
        if args.temp_cmd == "gc":
            out({"expired": addr.gc_temps(conn, tenant_id)})
            return 0

    if args.cmd == "address":
        if args.address_cmd == "rename":
            try:
                out(addr.rename(conn, tenant_id, args.address, local_part=args.local_part))
            except addr.AddressError as exc:
                raise SystemExit(f"error: {exc}") from exc
            return 0
        if args.address_cmd == "list":
            try:
                rows = addr.list_addresses(conn, tenant_id, args.kind)
            except addr.AddressError as exc:
                raise SystemExit(f"error: {exc}") from exc
            out({"addresses": [a.to_dict() for a in rows]})
            return 0
        try:
            if args.address_cmd == "show":
                out({"address": addr.get(conn, tenant_id, args.key).to_dict()})
            else:
                out({"address": addr.set_status(conn, tenant_id, args.key, args.status).to_dict()})
        except addr.AddressError as exc:
            raise SystemExit(f"error: {exc}") from exc
        return 0

    if args.cmd == "catchall":
        domain = _domain(conn, tenant_id, args.domain)
        if args.catchall_cmd == "off":
            conn.execute("DELETE FROM catch_alls WHERE domain_id = ?", (domain["id"],))
            conn.commit()
            out({"domain": domain["name"], "catch_alls": [],
                 "note": "unmatched mail is now rejected, not forwarded"})
            return 0
        if args.catchall_cmd == "show":
            rows = conn.execute("SELECT * FROM catch_alls WHERE domain_id = ?",
                                (domain["id"],)).fetchall()
            out({"domain": domain["name"], "catch_alls": [dict(r) for r in rows]})
            return 0
        if args.scope == "subdomain" and not args.subdomain:
            raise SystemExit("error: a subdomain catch-all needs --subdomain")
        cid = dom.new_id("ca")
        conn.execute(
            "INSERT INTO catch_alls (id, domain_id, scope, subdomain, action, target, enabled,"
            " created_at, updated_at) VALUES (?,?,?,?,?,?,1,?,?)",
            (cid, domain["id"], args.scope, args.subdomain, args.action, args.target,
             dom.now(), dom.now()))
        conn.commit()
        out({"catch_all": dict(conn.execute("SELECT * FROM catch_alls WHERE id = ?", (cid,)).fetchone())})
        return 0

    if args.cmd == "forward":
        domain = None
        if args.address_id:
            address = addr.get(conn, tenant_id, args.address_id)
            domain = _domain(conn, tenant_id, address.domain_id)
        elif args.domain:
            domain = _domain(conn, tenant_id, args.domain)
        if not domain:
            raise SystemExit("error: provide --domain or --address-id")
        rid = dom.new_id("fwd")
        conn.execute(
            "INSERT INTO forward_rules (id, domain_id, address_id, target_kind, target, match,"
            " enabled, created_at) VALUES (?,?,?,?,?,?,1,?)",
            (rid, domain["id"], args.address_id, args.target_kind, args.target, "{}", dom.now()))
        conn.commit()
        out({"rule": dict(conn.execute("SELECT * FROM forward_rules WHERE id = ?", (rid,)).fetchone())})
        return 0

    if args.cmd == "sig":
        try:
            out({"signature": sending.add_signature(
                conn, tenant_id, name=args.name, html=args.html,
                agent_ref=args.agent, is_default=args.default)})
        except sending.SendError as exc:
            raise SystemExit(f"error: {exc}") from exc
        return 0

    if args.cmd == "send":
        if args.send_cmd == "approve":
            try:
                out(sending.approve(conn, tenant_id, args.job_id))
            except sending.SendError as exc:
                raise SystemExit(f"error: {exc}") from exc
            return 0
        try:
            out(sending.send(conn, tenant_id, sender=args.sender, to=[args.to],
                             subject=args.subject, text=args.text, html=args.html,
                             at=args.at, requires_review=bool(args.review),
                             idempotency_key=args.idempotency_key, signature_id=args.signature))
        except (sending.SendError, addr.AddressError) as exc:
            raise SystemExit(f"error: {exc}") from exc
        return 0

    if args.cmd == "messages":
        out({"messages": sending.messages(conn, tenant_id, address_id=args.address,
                                          limit=args.limit)})
        return 0

    if args.cmd == "thread":
        try:
            out(sending.thread(conn, tenant_id, args.thread_id))
        except sending.SendError as exc:
            raise SystemExit(f"error: {exc}") from exc
        return 0

    if args.cmd == "route":
        out(routing.resolve(conn, tenant_id, args.address).to_dict())
        return 0

    if args.cmd == "ingest":
        payload = json.load(sys.stdin)
        out(sending.ingest(conn, tenant_id, payload, provider=args.provider))
        return 0




# --------------------------------------------------------------------------- servers
#
# `postage serve` is the whole thing in one process: http for control, smtp for mail,
# dns for the zone. each piece can also be run alone, which is what you do when the
# host wants them on different addresses or behind different supervision.


def _serve(conn, tenant_id, args) -> int:
    import asyncio
    import threading
    import time as _time

    import uvicorn

    from . import smtpd_in
    from .api import create_app

    loop = asyncio.new_event_loop()
    started: dict = {}

    async def boot():
        if not args.no_smtp:
            started["inbound"] = await smtpd_in.serve(
                conn, tenant_id, mode="inbound", host=args.host, port=args.smtp_port)
            started["submission"] = await smtpd_in.serve(
                conn, tenant_id, mode="submission", host=args.host, port=args.submission_port)
        if not args.no_imap:
            started["imap"] = await imap.serve(conn, tenant_id, host=args.host,
                                               port=args.imap_port)
        if not args.no_dns:
            started["dns"] = await dnsauth.serve(conn, host=args.host, port=args.dns_port)

    def run_loop():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(boot())
        loop.run_forever()

    threading.Thread(target=run_loop, daemon=True).start()
    _time.sleep(0.4)
    print(f"postage: smtp :{args.smtp_port}  submission :{args.submission_port}  "
          f"imap :{args.imap_port}  dns :{args.dns_port}  api :{args.port}", file=sys.stderr)
    uvicorn.run(create_app(conn, tenant_id), host=args.host, port=args.port, log_level="warning")
    return 0


def _smtp(conn, tenant_id, args) -> int:
    import asyncio

    from . import smtpd_in

    async def main():
        server = await smtpd_in.serve(conn, tenant_id, mode=args.mode, host=args.host,
                                      port=args.port, check_auth_dns=args.check_dkim)
        print(f"postage {args.mode} smtp on {args.host}:{server.sockets[0].getsockname()[1]}",
              file=sys.stderr)
        async with server:
            await server.serve_forever()

    asyncio.run(main())
    return 0


def _dns(conn, args) -> int:
    import asyncio

    async def main():
        transports = await dnsauth.serve(conn, host=args.host, port=args.port)
        print(f"postage dns on {args.host}:{args.port} (udp+tcp), "
              f"mx {dnsauth.MAIL_HOST}", file=sys.stderr)
        await asyncio.Event().wait()

    asyncio.run(main())
    return 0


if __name__ == "__main__":
    sys.exit(main())
