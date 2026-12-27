import pathlib
p = pathlib.Path('src/api.py'); s = p.read_text()

s = s.replace('''    @app.patch("/v1/mail-api/messages/{message_id}")
    def message_mark(''',
'''    def _message_row(message_id: str, tenant_id: str):
        row = conn.execute("SELECT * FROM messages WHERE tenant_id = ? AND id = ?",
                           (tenant_id, message_id)).fetchone()
        if not row:
            raise HTTPException(404, f"no message {message_id}")
        return row

    @app.get("/v1/mail-api/messages/{message_id}/links")
    def message_links(message_id: str, expand: int = 0,
                      key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        """unwrapped offline by default. expand=1 follows the chain, which tells the sender."""
        row = _message_row(message_id, key["tenant_id"])
        extracted = json.loads(row["extracted"] or "{}")
        found = extracted.get("links")
        if not found:
            found = links.extract(row["text"] or "", row["html"] or "",
                                  sender_domain=(row["from_addr"] or "").rsplit("@", 1)[-1])
        if expand:
            found = [{**link, "expanded": links.expand(link["clean"] or link["url"])}
                     for link in found]
        return {"message_id": message_id, "links": found,
                "summary": links.summarize(found), "expanded": bool(expand)}

    @app.get("/v1/mail-api/messages/{message_id}/screening")
    def message_screening(message_id: str,
                          key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        row = _message_row(message_id, key["tenant_id"])
        extracted = json.loads(row["extracted"] or "{}")
        screened = extracted.get("screening")
        if not screened:
            raise HTTPException(409, "this message was stored before screening ran; "
                                     "re-run postage message screen")
        return {"message_id": message_id, "status": row["status"],
                "trust_score": row["trust_score"], "trust_verdict": row["trust_verdict"],
                "held": row["status"] == "quarantined", **screened}

    @app.get("/v1/mail-api/attachments/{attachment_id}/text")
    def attachment_text(attachment_id: str,
                        key: dict = Depends(surface_auth("mail_api", "mail:read"))):
        """what the file says, read locally. no model, same bytes same text."""
        try:
            row, data = attachments.read(conn, key["tenant_id"], attachment_id)
        except attachments.AttachmentError as exc:
            raise HTTPException(404, str(exc)) from exc
        stored = dict(row)
        text = stored.get("text")
        if text is None:
            read = attachment_text.text_of(data, stored["content_type"], stored["filename"])
            conn.execute("UPDATE attachments SET text = ?, text_method = ?, text_chars = ?,"
                         " text_reason = ?, text_at = ? WHERE id = ?",
                         (read["text"], read["method"], read["chars"], read["reason"],
                          db.now(), attachment_id))
            conn.commit()
            return {"attachment_id": attachment_id, "filename": stored["filename"], **read}
        return {"attachment_id": attachment_id, "filename": stored["filename"], "text": text,
                "method": stored.get("text_method"), "chars": stored.get("text_chars") or 0,
                "truncated": False, "reason": stored.get("text_reason") or "",
                "size": stored["size"]}

    @app.patch("/v1/mail-api/messages/{message_id}")
    def message_mark(''')

s = s.replace("from . import addresses as addr, attachments, drafts, events, links, mime, sending, threads, webhooks",
              "from . import (addresses as addr, attachment_text, attachments, drafts, events, links,\n"
              "               mime, sending, threads, webhooks)")
p.write_text(s)
print("api3 ok")
