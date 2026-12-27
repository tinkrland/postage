import pathlib

# ---------------------------------------------------------------- schema: attachment text
p = pathlib.Path('src/db.py'); s = p.read_text()
s = s.replace('''    "domains": {
        "mail_host": "TEXT",''', '''    "attachments": {
        "text": "TEXT",
        "text_method": "TEXT",
        "text_chars": "INTEGER NOT NULL DEFAULT 0",
        "text_reason": "TEXT",
        "text_at": "TEXT",
    },
    "domains": {
        "mail_host": "TEXT",''')
p.write_text(s)

# ---------------------------------------------------------------- attachments: read on save
p = pathlib.Path('src/attachments.py'); s = p.read_text()
s = s.replace("from . import", "from . import attachment_text,", 1) if "from . import" in s else s
if "attachment_text" not in s.split("\n\n")[0] + s[:1200]:
    s = s.replace('"""\nfrom __future__ import annotations', '"""\nfrom __future__ import annotations', 1)
    s = s.replace("from .db import", "from . import attachment_text\nfrom .db import", 1)

s = s.replace('''    name = safe_name(filename)
    conn.execute(
        "INSERT INTO attachments (id, tenant_id, message_id, draft_id, filename,"
        " content_type, size, sha256, path, inline, created_at)"''',
'''    name = safe_name(filename)
    # read the file now, deterministically: the same bytes give the same text, and a
    # caller never has to wonder whether a search covers what is inside an attachment
    read = attachment_text.text_of(data, content_type or "", name)
    conn.execute(
        "INSERT INTO attachments (id, tenant_id, message_id, draft_id, filename,"
        " content_type, size, sha256, path, inline, text, text_method, text_chars,"
        " text_reason, text_at, created_at)"''')

s = s.replace('''         (attachment_id, tenant_id, message_id, draft_id, name, content_type or
          "application/octet-stream", len(data), hashlib.sha256(data).hexdigest(),''',
'''         (attachment_id, tenant_id, message_id, draft_id, name, content_type or
          "application/octet-stream", len(data), hashlib.sha256(data).hexdigest(),''')
p.write_text(s)
print("part 1 done")
