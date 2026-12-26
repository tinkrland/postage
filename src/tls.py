"""starttls: the listener's certificate, and the one rule that matters.

a password typed into a submission port that has not been upgraded is a password sent
in the clear. so `smtpd_in` refuses AUTH before STARTTLS unless someone deliberately
sets `POSTAGE_ALLOW_CLEARTEXT_AUTH=1`, and this module is what makes the upgrade
possible at all.

two ways a certificate gets here:

  * `postage tls init --host mx.example.com` writes a self-signed pair under
    `~/.postage/tls`. fine for a test, and for opportunistic TLS between servers where
    the peer does not verify.
  * point `POSTAGE_TLS_CERT` / `POSTAGE_TLS_KEY` at a real pair (letsencrypt, or the
    cert your load balancer already has). a self-signed cert on a public submission
    port will be rejected by every client that verifies, which is most of them.

we do not pretend to run ACME. a mail server that renews its own certificate is a
different project, and half an ACME client is worse than none.
"""
from __future__ import annotations

import datetime
import ipaddress
import os
import ssl
from pathlib import Path

DEFAULT_DIR = Path(os.environ.get("POSTAGE_TLS_DIR", str(Path.home() / ".postage" / "tls")))


def paths() -> tuple[Path, Path]:
    cert = Path(os.environ.get("POSTAGE_TLS_CERT") or DEFAULT_DIR / "cert.pem")
    key = Path(os.environ.get("POSTAGE_TLS_KEY") or DEFAULT_DIR / "key.pem")
    return cert, key


def available() -> bool:
    cert, key = paths()
    return cert.exists() and key.exists()


def allow_cleartext_auth() -> bool:
    """false by default. a password in the clear is a password on the wire."""
    return os.environ.get("POSTAGE_ALLOW_CLEARTEXT_AUTH") == "1"


def server_context() -> ssl.SSLContext | None:
    """None when there is no certificate, which makes the listener say so instead of lying."""
    if not available():
        return None
    cert, key = paths()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return context


def client_context() -> ssl.SSLContext:
    """opportunistic outbound TLS: encrypt when the peer offers it, do not fail on a
    self-signed peer certificate. dkim is what proves the message, not the tls session."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def generate(host: str, *, cert_path: Path | None = None, key_path: Path | None = None,
             days: int = 365, force: bool = False) -> dict:
    """a self-signed pair, with the host as a SAN so clients that do look are not lied to."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    cert_path = Path(cert_path) if cert_path else paths()[0]
    key_path = Path(key_path) if key_path else paths()[1]
    if cert_path.exists() and not force:
        return {"cert": str(cert_path), "key": str(key_path), "created": False,
                "reason": "already exists; pass --force to replace"}

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    alt_names: list[x509.GeneralName] = []
    try:
        alt_names.append(x509.IPAddress(ipaddress.ip_address(host)))
    except ValueError:
        alt_names.append(x509.DNSName(host))
    stamp = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(stamp - datetime.timedelta(minutes=5))
        .not_valid_after(stamp + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(alt_names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()))
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    return {"cert": str(cert_path), "key": str(key_path), "created": True,
            "host": host, "expires_in_days": days, "self_signed": True}


def describe() -> dict:
    cert, key = paths()
    info = {"cert": str(cert), "key": str(key), "present": cert.exists() and key.exists()}
    if cert.exists():
        try:
            from cryptography import x509
            parsed = x509.load_pem_x509_certificate(cert.read_bytes())
            info["subject"] = parsed.subject.rfc4514_string()
            info["not_after"] = parsed.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception as exc:
            info["error"] = f"{type(exc).__name__}: {exc}"
    return info
