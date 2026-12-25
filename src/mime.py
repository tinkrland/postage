"""minimal mime: build a message an smtp server accepts, parse one a webhook
hands over. enough for agent mail, no more."""
from __future__ import annotations

import base64
import re
import uuid
from email.utils import formatdate


def _b64(value: str) -> str:
    raw = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return "\n".join(raw[i:i + 76] for i in range(0, len(raw), 76))


def _header(value: str) -> str:
    try:
        value.encode("ascii")
        return value
    except UnicodeEncodeError:
        return f"=?utf-8?B?{base64.b64encode(value.encode()).decode()}?="


def strip_html(html: str = "") -> str:
    text = re.sub(r"<style[\s\S]*?</style>", "", html, flags=re.I)
    text = re.sub(r"<script[\s\S]*?</script>", "", text, flags=re.I)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.I)
    text = re.sub(r"</(p|div|li|tr|h[1-6])>", "\n", text, flags=re.I)
    text = re.sub(r"<[^>]+>", "", text)
    for entity, char in (("&nbsp;", " "), ("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">")):
        text = text.replace(entity, char)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def build(*, sender: str, to: list[str], cc: list[str] | None = None, subject: str = "",
          text: str = "", html: str = "", headers: dict | None = None,
          in_reply_to: str | None = None, references: list[str] | None = None,
          message_id: str | None = None, bcc: list[str] | None = None,
          attachments: list[dict] | None = None) -> tuple[str, str]:
    """build the message an smtp server will accept.

    bcc is deliberately never written into the headers: the envelope carries it, and a
    Bcc line in the message is the classic way to leak a recipient list. attachments wrap
    the whole thing in multipart/mixed, because a mail client that sees a file inside
    multipart/alternative shows it as text.
    """
    cc = cc or []
    attachments = attachments or []
    domain = sender.split("@")[-1] if "@" in sender else "postage.local"
    mid = message_id or f"<{uuid.uuid4().hex}@{domain}>"
    lines = [
        f"From: {sender}",
        f"To: {', '.join(to)}",
    ]
    if cc:
        lines.append(f"Cc: {', '.join(cc)}")
    lines += [
        f"Subject: {_header(subject)}",
        f"Date: {formatdate(localtime=False)}",
        f"Message-ID: {mid}",
    ]
    if in_reply_to:
        lines.append(f"In-Reply-To: {in_reply_to}")
    if references:
        lines.append(f"References: {' '.join(references)}")
    lines.append("MIME-Version: 1.0")
    for key, value in (headers or {}).items():
        lines.append(f"{key}: {value}")

    boundary = f"postage_{uuid.uuid4().hex}"
    lines.append(f'Content-Type: multipart/alternative; boundary="{boundary}"')
    lines.append("")
    lines.append(f"--{boundary}")
    lines.append('Content-Type: text/plain; charset="utf-8"')
    lines.append("Content-Transfer-Encoding: base64")
    lines.append("")
    lines.append(_b64(text or strip_html(html)))
    if html:
        lines.append(f"--{boundary}")
        lines.append('Content-Type: text/html; charset="utf-8"')
        lines.append("Content-Transfer-Encoding: base64")
        lines.append("")
        lines.append(_b64(html))
    lines.append(f"--{boundary}--")

    if attachments:
        mixed = f"postage_{uuid.uuid4().hex}"
        head, _, body = "\r\n".join(lines).partition("\r\n\r\n")
        head = head.replace(f'Content-Type: multipart/alternative; boundary="{boundary}"',
                            f'Content-Type: multipart/mixed; boundary="{mixed}"')
        out = [head, "", f"--{mixed}", f'Content-Type: multipart/alternative; boundary="{boundary}"', ""]
        out.extend(body.split("\r\n"))
        for attachment in attachments:
            data = attachment.get("data") or b""
            if isinstance(data, str):
                data = data.encode()
            filename = attachment.get("filename") or "attachment"
            out.append(f"--{mixed}")
            out.append(f'Content-Type: {attachment.get("content_type") or "application/octet-stream"}')
            out.append("Content-Transfer-Encoding: base64")
            out.append(f'Content-Disposition: attachment; filename="{filename}"')
            out.append("")
            out.append(_b64_bytes(data))
        out.append(f"--{mixed}--")
        out.append("")
        return "\r\n".join(out), mid

    lines.append("")
    return "\r\n".join(lines), mid


def _b64_bytes(data: bytes) -> str:
    raw = base64.b64encode(data).decode("ascii")
    return "\n".join(raw[i:i + 76] for i in range(0, len(raw), 76))


def _clean_id(value: str | None) -> str | None:
    """message ids come wrapped in angle brackets, and some clients send several."""
    if not value:
        return None
    text = value.strip()
    if "<" in text and ">" in text:
        text = text[text.index("<"):text.index(">") + 1]
    return text or None


def _id_list(value: str | None) -> list[str]:
    """References is a whitespace-separated chain of ids, oldest first."""
    if not value:
        return []
    ids = re.findall(r"<[^>]+>", value)
    return ids or [x for x in value.split() if "@" in x]


def parse(raw: str) -> dict:
    head, _, body = (raw or "").partition("\n\n")
    if not _:
        head, _, body = (raw or "").partition("\r\n\r\n")
    headers: dict[str, str] = {}
    current = None
    for line in head.splitlines():
        if line[:1] in (" ", "\t") and current:
            headers[current] += " " + line.strip()
            continue
        if ":" not in line:
            continue
        current, _, value = line.partition(":")
        headers[current.strip().lower()] = value.strip()

    def decode(value: str | None) -> str:
        if not value:
            return ""
        m = re.match(r"=\?utf-8\?B\?(.+)\?=$", value, re.I)
        if m:
            try:
                return base64.b64decode(m.group(1)).decode("utf-8", "replace")
            except Exception:
                return value
        return value

    split = lambda v: [x.strip() for x in (v or "").split(",") if x.strip()]  # noqa: E731
    return {
        "headers": headers,
        "from": headers.get("from", ""),
        "to": split(headers.get("to")),
        "cc": split(headers.get("cc")),
        "subject": decode(headers.get("subject")),
        "message_id": _clean_id(headers.get("message-id")),
        "in_reply_to": _clean_id(headers.get("in-reply-to")),
        "refs": _id_list(headers.get("references")),
        "text": body,
        "html": "",
    }


# --------------------------------------------------------------------------- helpers
#
# the rest of the service works with the same handful of shapes: a message split into
# (headers, body), one header looked up case-insensitively, and text derived from html
# or the other way round. keeping them here means dkim, delivery and the smtp server
# all parse mail the same way.


def split(raw: bytes | str) -> tuple[list[tuple[str, str]], bytes]:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "surrogateescape")
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
        if not sep:
            body = b""
    headers: list[tuple[str, str]] = []
    for line in head.replace(b"\r\n", b"\n").decode("utf-8", "surrogateescape").split("\n"):
        if line[:1] in (" ", "\t") and headers:
            name, value = headers[-1]
            headers[-1] = (name, value + " " + line.strip())
        elif ":" in line:
            name, value = line.split(":", 1)
            headers.append((name.strip(), value.strip()))
    return headers, body


def header_value(headers: list[tuple[str, str]], name: str) -> str | None:
    for key, value in headers:
        if key.lower() == name.lower():
            return value
    return None


def html_to_text(html: str = "") -> str:
    return strip_html(html)


def text_to_html(text: str = "") -> str:
    escaped = (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    return "<p>" + escaped.replace("\n\n", "</p><p>").replace("\n", "<br>") + "</p>"


def strip_addresses(text: str = "") -> str:
    """drop emails and domain names before looking for a brand mark, so a customer
    domain like satchelpost.dev does not read as our own watermark."""
    without_emails = re.sub(r"[\w.+-]+@[\w.-]+", " ", text or "")
    return re.sub(r"\b[\w-]+\.(?:dev|com|app|io|co|org|email|net)\b", " ", without_emails)
