"""what a non-text attachment says, read locally.

an agent cannot read a pdf by looking at it, and sending the bytes to a model is
both slow and a privacy decision nobody asked for. so text comes out of the file
here, deterministically: pdf text objects, office zip xml, html, csv, and ocr
through tesseract when it is installed. the same bytes always produce the same
text, which is what makes it testable and what makes it safe to run on every
message without a budget.

when a reader is missing the answer is a reason, not an exception: a caller can
tell "no text in this file" apart from "this machine cannot read this file".
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import zipfile
import zlib

MAX_CHARS = 200_000
TIMEOUT = 20

TEXTUAL = ("text/", "application/json", "application/xml", "application/csv",
           "application/x-yaml", "application/javascript", "message/")
IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".gif", ".webp")
OFFICE_SUFFIXES = (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp")


def available() -> dict:
    """which readers this machine actually has."""
    return {"pdftotext": shutil.which("pdftotext"), "tesseract": shutil.which("tesseract"),
            "pdf_builtin": True}


def _run(argv: list[str], *, stdin: bytes | None = None) -> tuple[int, bytes, str]:
    try:
        done = subprocess.run(argv, input=stdin, capture_output=True, timeout=TIMEOUT)
        return done.returncode, done.stdout, done.stderr.decode("utf-8", "replace")[:200]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, b"", f"{type(exc).__name__}: {exc}"[:200]


def _decode(data: bytes) -> str:
    for encoding in ("utf-8", "utf-16", "cp1252", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def _strip_markup(text: str) -> str:
    text = re.sub(r"<(script|style)\b.*?</\1>", " ", text, flags=re.I | re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    text = (text.replace("&nbsp;", " ").replace("&amp;", "&").replace("&lt;", "<")
                .replace("&gt;", ">").replace("&quot;", '"'))
    return re.sub(r"[ \t\r\f\v]+", " ", text)


# --------------------------------------------------------------------- pdf

_STREAM = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.S)
_TEXT_OP = re.compile(rb"\((?:\\.|[^\\()])*\)\s*(?:Tj|')|\[(?:[^\[\]]|\\.)*\]\s*TJ", re.S)
_LITERAL = re.compile(rb"\((?:\\.|[^\\()])*\)")
_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f",
            b"(": b"(", b")": b")", b"\\": b"\\"}


def _pdf_unescape(literal: bytes) -> str:
    body = literal[1:-1]
    out = bytearray()
    index = 0
    while index < len(body):
        char = body[index:index + 1]
        if char != b"\\":
            out.extend(char)
            index += 1
            continue
        nxt = body[index + 1:index + 2]
        if nxt in _ESCAPES:
            out.extend(_ESCAPES[nxt])
            index += 2
        elif nxt.isdigit():
            octal = body[index + 1:index + 4]
            digits = b""
            for byte in octal:
                if 48 <= byte <= 55 and len(digits) < 3:
                    digits += bytes([byte])
                else:
                    break
            out.append(int(digits or b"0", 8) & 0xFF)
            index += 1 + len(digits)
        else:
            out.extend(nxt)
            index += 2
    return _decode(bytes(out))


def _pdf_builtin(data: bytes) -> str:
    """pull the text operators out of a pdf. good enough for a receipt, honest about the rest."""
    pieces: list[str] = []
    for match in _STREAM.finditer(data):
        raw = match.group(1)
        try:
            raw = zlib.decompress(raw)
        except zlib.error:
            pass
        for op in _TEXT_OP.finditer(raw):
            chunk = op.group(0)
            if chunk.endswith(b"TJ"):
                literals = _LITERAL.findall(chunk)
                pieces.append("".join(_pdf_unescape(lit) for lit in literals))
            else:
                literal = _LITERAL.search(chunk)
                if literal:
                    pieces.append(_pdf_unescape(literal.group(0)))
            pieces.append("\n" if chunk.rstrip().endswith(b"'") else "")
    text = "".join(pieces)
    # pdf text runs have no spaces between operators; keep line structure, collapse the rest
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in text.splitlines()]
    return "\n".join(line for line in lines if line)


def _pdf(data: bytes) -> tuple[str, str]:
    tool = shutil.which("pdftotext")
    if tool:
        code, out, err = _run([tool, "-layout", "-enc", "UTF-8", "-", "-"], stdin=data)
        if code == 0 and out.strip():
            return _decode(out), "pdftotext"
    return _pdf_builtin(data), "pdf_builtin"


# --------------------------------------------------------------------- office


def _office(data: bytes, suffix: str) -> tuple[str, str]:
    """docx and friends are a zip of xml. the text is the text nodes."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return "", "unreadable"
    names = [n for n in archive.namelist()
             if n.startswith("word/") and n.endswith(".xml") and "document" in n]
    names += [n for n in archive.namelist() if n.startswith("ppt/slides/slide")]
    names += [n for n in archive.namelist() if n in ("xl/sharedStrings.xml", "content.xml")]
    chunks: list[str] = []
    for name in sorted(set(names)):
        try:
            xml = archive.read(name).decode("utf-8", "replace")
        except KeyError:
            continue
        xml = xml.replace("</w:p>", "\n").replace("</a:p>", "\n").replace("<w:br/>", "\n")
        chunks.append(_strip_markup(xml))
    text = "\n".join(chunk for chunk in chunks if chunk.strip())
    return re.sub(r"\n{3,}", "\n\n", text), "office_xml"


# --------------------------------------------------------------------- images


def _image(data: bytes, suffix: str) -> tuple[str, str]:
    tool = shutil.which("tesseract")
    if not tool:
        return "", "no_ocr"
    with _temp(data, suffix) as path:
        code, out, _err = _run([tool, path, "stdout", "--psm", "6"])
    if code != 0:
        return "", "ocr_failed"
    return _decode(out), "tesseract"


class _temp:
    """tesseract and pdftotext want a path; write one, and always take it away."""

    def __init__(self, data: bytes, suffix: str):
        self.data, self.suffix, self.path = data, suffix, None

    def __enter__(self) -> str:
        import tempfile
        handle, self.path = tempfile.mkstemp(suffix=self.suffix or ".bin")
        with os.fdopen(handle, "wb") as fh:
            fh.write(self.data)
        return self.path

    def __exit__(self, *exc) -> None:
        if self.path and os.path.exists(self.path):
            os.unlink(self.path)


# --------------------------------------------------------------------- entry


def text_of(data: bytes, content_type: str = "", filename: str = "") -> dict:
    """the text in a file, the way it was read, and why it was not if it was not."""
    content_type = (content_type or "").lower()
    suffix = os.path.splitext((filename or "").lower())[1]
    size = len(data or b"")

    if not data:
        return {"text": "", "method": "empty", "chars": 0, "truncated": False,
                "reason": "no bytes", "size": 0}

    text, method, reason = "", "unknown", ""
    if content_type.startswith(TEXTUAL) or suffix in (".txt", ".csv", ".md", ".log", ".yaml",
                                                      ".yml", ".json", ".xml", ".eml"):
        text = _decode(data)
        if suffix in (".html", ".htm") or "html" in content_type:
            text = _strip_markup(text)
        method = "decode"
    elif content_type == "application/pdf" or suffix == ".pdf":
        text, method = _pdf(data)
    elif suffix in OFFICE_SUFFIXES or "officedocument" in content_type:
        text, method = _office(data, suffix)
    elif content_type.startswith("image/") or suffix in IMAGE_SUFFIXES:
        text, method = _image(data, suffix or ".png")
        if method == "no_ocr":
            reason = "tesseract is not installed; install it to read images"
    elif content_type.startswith("message/"):
        text = _decode(data)
        method = "decode"
    else:
        reason = f"no reader for {content_type or suffix or 'this type'}"

    text = (text or "").strip()
    truncated = len(text) > MAX_CHARS
    if truncated:
        text = text[:MAX_CHARS]
    if not text and not reason:
        reason = "no text found"
    return {"text": text, "method": method, "chars": len(text), "truncated": truncated,
            "reason": reason, "size": size}


def as_json(result: dict) -> str:
    return json.dumps({k: v for k, v in result.items() if k != "text"})
