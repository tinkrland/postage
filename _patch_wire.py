import pathlib
p = pathlib.Path('src/sending.py'); s = p.read_text()

s = s.replace("from . import attachments as atts, delivery, dnsauth, mime, routing, trust, webhooks",
              "from . import attachments as atts, delivery, dnsauth, links, mime, routing, screening, trust, webhooks")

s = s.replace('''    scored = trust.score(parsed["subject"], parsed["text"], parsed["html"])
    extracted = trust.extract(parsed["subject"], parsed["text"], parsed["html"])
    if check_dkim and raw_bytes:
        verdict = dnsauth.verify_inbound(raw_bytes)
        extracted["dkim"] = {"ok": verdict.ok, "reason": verdict.reason,
                             "domain": verdict.domain, "selector": verdict.selector}''',
'''    scored = trust.score(parsed["subject"], parsed["text"], parsed["html"])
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
    hold = screened["hold"] or scored["verdict"] == "hostile"''')

s = s.replace('''        subaddress = route.subaddress or subaddresses.get(recipient.lower())
        labels = [subaddress] if subaddress else []''',
'''        subaddress = route.subaddress or subaddresses.get(recipient.lower())
        labels = ([subaddress] if subaddress else []) + screened["labels"]''')

s = s.replace('''                 "quarantined" if scored["verdict"] == "hostile" else "received",
                 scored["score"], scored["verdict"], json.dumps(extracted),''',
'''                 "quarantined" if hold else "received",
                 final_score, final_verdict, json.dumps(extracted),''')

s = s.replace('''                                 "trust": scored})''',
'''                                 "trust": {"score": final_score, "verdict": final_verdict,
                                           "signals": screened["signals"]}})''')

s = s.replace('''                "trust": scored, "extracted": extracted,''',
'''                "trust": {"score": final_score, "verdict": final_verdict,
                          "signals": screened["signals"], "labels": screened["labels"]},
                "extracted": extracted,''')

# search reaches inside attachments now, because the text was read when they arrived
s = s.replace('''        sql += (" AND (m.subject LIKE ? OR m.text LIKE ? OR m.from_addr LIKE ?"
                " OR m.to_addrs LIKE ?)")
        params.extend([like, like, like, like])''',
'''        sql += (" AND (m.subject LIKE ? OR m.text LIKE ? OR m.from_addr LIKE ?"
                " OR m.to_addrs LIKE ? OR EXISTS (SELECT 1 FROM attachments a"
                " WHERE a.message_id = m.id AND a.text LIKE ?))")
        params.extend([like, like, like, like, like])''')

p.write_text(s)
print("wired")
