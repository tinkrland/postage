"""dkim: our own keys, our own signatures.

we sign outbound mail with a key per domain (and per selector, so rotation does not
break mail already in flight), publish the public half as a TXT record in a zone we
serve ourselves, and verify signatures on the way in.

canonicalisation is relaxed/relaxed, hashing is rsa-sha256. nothing here delegates to
a third party, which is the point: a signature is only worth what the DNS answer next
to it is worth.
"""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

SIGNED_HEADERS = (
    "from", "to", "cc", "subject", "date", "message-id",
    "mime-version", "content-type", "reply-to", "in-reply-to", "references",
)


def new_key(bits: int = 2048) -> tuple[str, str]:
    """returns (private_pem, public_pem). 2048 is the floor every receiver accepts."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    priv = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return priv, pub


def dns_record(public_pem: str) -> str:
    """the p= value for <selector>._domainkey.<domain>, without the key type prefix."""
    body = "".join(
        line for line in public_pem.strip().splitlines() if "-----" not in line
    )
    return f"v=DKIM1; k=rsa; p={body}"


# --------------------------------------------------------------------------- canonicalisation


def _relaxed_body(body: bytes) -> bytes:
    text = body.replace(b"\r\n", b"\n").decode("utf-8", "surrogateescape")
    lines = [re.sub(r"[ \t]+", " ", line).rstrip(" \t") for line in text.split("\n")]
    while lines and lines[-1] == "":
        lines.pop()
    return ("\r\n".join(lines) + "\r\n").encode("utf-8", "surrogateescape")


def _relaxed_header(name: str, value: str) -> str:
    collapsed = re.sub(r"\s+", " ", value.strip())
    return f"{name.strip().lower()}:{collapsed}"


def split_message(raw: bytes) -> tuple[list[tuple[str, str]], bytes]:
    """(headers in order, body). folding is preserved in the value, unfolded on use."""
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
        body = body if sep else b""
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


# --------------------------------------------------------------------------- signing


@dataclass
class SignResult:
    raw: bytes
    signature: str
    body_hash: str


def sign(raw: bytes, *, domain: str, selector: str, private_pem: str) -> SignResult:
    """prepend a DKIM-Signature to an already-built message."""
    headers, body = split_message(raw)
    body_hash = base64.b64encode(hashlib.sha256(_relaxed_body(body)).digest()).decode()

    signed_names = [n for n in SIGNED_HEADERS if header_value(headers, n) is not None]
    canonical_headers = "".join(
        _relaxed_header(name, header_value(headers, name) or "") + "\r\n"
        for name in signed_names
    )
    fields = (
        f"v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s={selector}; "
        f"t={__import__('time').time_ns() // 1_000_000_000}; "
        f"h={':'.join(signed_names)}; bh={body_hash}; b="
    )
    signing_input = (canonical_headers + _relaxed_header("DKIM-Signature", fields)).encode()
    key = serialization.load_pem_private_key(private_pem.encode(), password=None)
    signature = base64.b64encode(
        key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    ).decode()

    dkim_header = f"DKIM-Signature: {fields}{signature}\r\n"
    return SignResult(raw=dkim_header.encode() + raw, signature=signature, body_hash=body_hash)


# --------------------------------------------------------------------------- verifying


@dataclass
class VerifyResult:
    ok: bool
    reason: str
    domain: str | None = None
    selector: str | None = None


def verify(raw: bytes, public_pem: str) -> VerifyResult:
    """check a message we hold against the key we hold. inbound mail from the wider
    internet is checked against DNS (dnsauth.verify_inbound), not this."""
    headers, body = split_message(raw)
    dkim = header_value(headers, "DKIM-Signature")
    if not dkim:
        return VerifyResult(False, "no signature")

    tags = dict(
        (k.strip(), v.strip())
        for k, _, v in (part.partition("=") for part in dkim.split(";"))
        if k.strip()
    )
    signed_names = tags.get("h", "").split(":")
    claimed_b = tags.get("b", "")
    unsigned_dkim = re.sub(r"b=[^;]*", "b=", dkim, count=1)

    canonical_headers = ""
    for name in signed_names:
        value = header_value(headers, name)
        if value is None:
            return VerifyResult(False, f"missing signed header {name}")
        canonical_headers += _relaxed_header(name, value) + "\r\n"
    signing_input = (
        canonical_headers + _relaxed_header("DKIM-Signature", unsigned_dkim)
    ).encode()

    expected_bh = base64.b64encode(hashlib.sha256(_relaxed_body(body)).digest()).decode()
    if expected_bh != tags.get("bh"):
        return VerifyResult(False, "body hash mismatch", tags.get("d"), tags.get("s"))

    key = serialization.load_pem_public_key(public_pem.encode())
    try:
        key.verify(
            base64.b64decode(claimed_b), signing_input, padding.PKCS1v15(), hashes.SHA256()
        )
    except Exception:
        return VerifyResult(False, "signature mismatch", tags.get("d"), tags.get("s"))
    return VerifyResult(True, "ok", tags.get("d"), tags.get("s"))
