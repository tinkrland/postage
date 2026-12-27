import pathlib
p = pathlib.Path('src/cli.py'); s = p.read_text()

s = s.replace('''    message.add_argument("--label")''',
'''    message.add_argument("--label")
    message.add_argument("--expand", action="store_true",
                         help="with links: follow the chain for real, which tells the sender")''')

s = s.replace('''        elif args.message_cmd == "release":''',
'''        elif args.message_cmd == "links":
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
        elif args.message_cmd == "release":''')

s = s.replace('''        elif args.attachment_cmd == "get":''',
'''        elif args.attachment_cmd == "text":
            try:
                row, data = attachments.read(conn, tenant_id, args.attachment_id)
            except attachments.AttachmentError as exc:
                raise SystemExit(f"error: {exc}") from exc
            stored = dict(row)
            if stored.get("text") is None:
                read = attachment_text.text_of(data, stored["content_type"], stored["filename"])
                conn.execute("UPDATE attachments SET text = ?, text_method = ?, text_chars = ?,"
                             " text_reason = ?, text_at = ? WHERE id = ?",
                             (read["text"], read["method"], read["chars"], read["reason"],
                              now(), args.attachment_id))
                conn.commit()
            else:
                read = {"text": stored["text"], "method": stored.get("text_method"),
                        "chars": stored.get("text_chars") or 0, "truncated": False,
                        "reason": stored.get("text_reason") or "", "size": stored["size"]}
            out({"attachment_id": args.attachment_id, "filename": stored["filename"], **read})
        elif args.attachment_cmd == "get":''')

s = s.replace('''    attachment.add_argument("attachment_id", nargs="?")''',
'''    attachment.add_argument("attachment_id", nargs="?")
    attachment.add_argument("--expand", action="store_true")''')

s = s.replace('''    message.add_argument("message_id", nargs="?")''',
'''    message.add_argument("message_id", nargs="?")''')

s = s.replace("from . import addresses as addr", "from . import addresses as addr")
s = s.replace("from . import delivery, dnsauth, imap",
              "from . import attachment_text, delivery, dnsauth, imap, links")
p.write_text(s)
print("cli3 ok")
