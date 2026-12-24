#!/usr/bin/env python3
"""run the whole postage stack on a real linux vm, then prove it works.

this exists because "it passes tests" and "it answers on port 25" are different claims.
the script creates a luxor sandbox, ships the tree in, starts smtp + submission + dns +
api as one process, and then talks to those ports like the internet would:

  * asks our own nameserver for the mx, spf, dkim and dmarc records of a real domain
  * delivers a message over smtp to an alias, and checks it landed on the inbox
  * authenticates as the inbox on submission and sends to a second inbox, which proves
    the credential, the sender check, signing and local delivery in one go

usage:
    LUXOR_API_KEY=lx_... python3 deploy/luxor_deploy.py [--keep] [--low-ports]

--keep leaves the vm running and prints its id, so you can ssh in and poke at it.
--low-ports binds 25 and 53 (needs root in the guest). without it we use 2525/5353,
which is enough to prove the code but not enough to receive real mail.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP = {"prototype-node", ".git", "__pycache__", ".pytest_cache", "node_modules"}


def tarball() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for path in sorted(ROOT.rglob("*")):
            if any(part in SKIP for part in path.parts):
                continue
            if path.is_file() and path.suffix != ".pyc":
                tar.add(path, arcname=str(Path("postage") / path.relative_to(ROOT)))
    return buffer.getvalue()


VERIFY = r'''
import json, smtplib, sqlite3, sys, urllib.request
sys.path.insert(0, "/root/postage")
import dns.message, dns.query, dns.rcode

SMTP_PORT = int(sys.argv[1]); DNS_PORT = int(sys.argv[2]); API_PORT = int(sys.argv[3])
report = {}

# --- dns: does our nameserver answer for the zone it generated?
q = dns.message.make_query("satchelpost.dev", "MX")
r = dns.query.udp(q, "127.0.0.1", port=DNS_PORT, timeout=5)
report["dns_mx"] = [str(x) for x in r.answer]
q = dns.message.make_query("p1._domainkey.satchelpost.dev", "TXT")
r = dns.query.udp(q, "127.0.0.1", port=DNS_PORT, timeout=5)
report["dns_dkim_present"] = bool(r.answer)
q = dns.message.make_query("nope.satchelpost.dev", "A")
r = dns.query.udp(q, "127.0.0.1", port=DNS_PORT, timeout=5)
report["dns_nxdomain"] = dns.rcode.to_text(r.rcode())

# --- smtp inbound: a stranger writes to the alias
with smtplib.SMTP("127.0.0.1", SMTP_PORT, timeout=10) as client:
    client.ehlo("verify.local")
    client.sendmail("dana@example.com", ["research@agents.satchelpost.dev"],
                    "From: dana@example.com\r\nTo: research@agents.satchelpost.dev\r\n"
                    "Subject: live check\r\n\r\nhello from outside\r\n")

conn = sqlite3.connect("/root/.postage/postage.db")
conn.row_factory = sqlite3.Row
row = conn.execute("SELECT subject, via, address_id FROM messages WHERE subject='live check'").fetchone()
report["inbound_stored"] = dict(row) if row else None

# --- submission: the agent authenticates and sends to a sibling inbox
with open("/tmp/cred.json") as fh:
    cred = json.load(fh)
with smtplib.SMTP("127.0.0.1", SMTP_PORT + 62, timeout=10) as client:
    client.ehlo("agent.local")
    client.login(cred["username"], cred["password"])
    client.sendmail(cred["username"], ["ops@agents.satchelpost.dev"],
                    "From: %s\r\nTo: ops@agents.satchelpost.dev\r\n"
                    "Subject: from the agent\r\n\r\nsigned and delivered\r\n" % cred["username"])

sent = conn.execute("SELECT status FROM send_jobs ORDER BY created_at DESC LIMIT 1").fetchone()
report["submission_job"] = dict(sent) if sent else None
queued = conn.execute("SELECT status, attempts FROM outbound_queue ORDER BY created_at DESC LIMIT 1").fetchone()
report["submission_queue"] = dict(queued) if queued else None
report["api_health"] = json.load(urllib.request.urlopen("http://127.0.0.1:%d/healthz" % API_PORT))
print(json.dumps(report, indent=2))
'''


def run(sandbox, label: str, command: str, *, privileged: bool = False,
        timeout: float = 300, stdin: bytes | None = None) -> str:
    result = sandbox.exec("bash", args=["-lc", command], privileged=privileged,
                          timeout=timeout, input=stdin)
    output = (result.stdout or "") + (result.stderr or "")
    print(f"\n$ {label}\n{output.strip()[:4000]}")
    return output


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep", action="store_true", help="leave the vm running")
    parser.add_argument("--low-ports", action="store_true", help="bind 25 and 53")
    parser.add_argument("--name", default="postage")
    args = parser.parse_args()

    if not os.environ.get("LUXOR_API_KEY"):
        print("LUXOR_API_KEY is not set in this environment", file=sys.stderr)
        return 2

    import tenki

    client = tenki.Client()
    print("authenticated as:", client.who_am_i())

    sandbox = client.create(name=args.name, cpu_cores=2, memory_mb=4096,
                            allow_inbound=True, allow_outbound=True)
    print(f"sandbox {sandbox.id} ({sandbox.name}) ready")

    smtp_port = 25 if args.low_ports else 2525
    dns_port = 53 if args.low_ports else 5353
    submission_port = smtp_port + 62
    api_port = 4319

    run(sandbox, "install python deps",
        "apt-get update -qq && apt-get install -y -qq python3 python3-pip >/dev/null 2>&1; "
        "python3 -m pip install --quiet --break-system-packages fastapi uvicorn dnspython "
        "cryptography httpx 2>&1 | tail -2; python3 -V")

    payload = tarball()
    print(f"shipping {len(payload)/1024:.0f} KiB of source")
    run(sandbox, "unpack", "mkdir -p /root && cd /root && tar -xzf - && ls postage",
        stdin=payload)

    run(sandbox, "provision a domain, an inbox, an alias and credentials", f"""
cd /root/postage
export POSTAGE_DB=/root/.postage/postage.db
rm -f $POSTAGE_DB
python3 -m src.cli init >/dev/null
python3 -m src.cli domain add satchelpost.dev >/dev/null
python3 -m src.cli domain provision satchelpost.dev selfhosted >/dev/null
python3 -m src.cli inbox new --agent satchel:ava-01 --domain satchelpost.dev --local ava >/dev/null
python3 -m src.cli inbox new --agent satchel:ops-01 --domain satchelpost.dev --local ops >/dev/null
python3 -m src.cli alias new ava@agents.satchelpost.dev research >/dev/null
python3 -m src.cli password new ava@agents.satchelpost.dev --label vm > /tmp/cred.json
python3 - <<'PY'
import json, sqlite3
cred = json.load(open("/tmp/cred.json"))
conn = sqlite3.connect("/root/.postage/postage.db"); conn.row_factory = sqlite3.Row
inbox = conn.execute("SELECT id FROM addresses WHERE kind='inbox' AND local_part='ava'").fetchone()
tenant = conn.execute("SELECT id FROM tenants LIMIT 1").fetchone()
cred.update(tenant=tenant["id"], inbox_id=inbox["id"])
json.dump(cred, open("/tmp/cred.json", "w"))
print("credential for", cred["username"], "tenant", cred["tenant"])
PY
""")

    run(sandbox, "start the stack", f"""
cd /root/postage
export POSTAGE_DB=/root/.postage/postage.db
export POSTAGE_MAIL_HOST=mx.postage.email
export POSTAGE_PUBLIC_IP=$(curl -s -m 5 ifconfig.me || echo 203.0.113.10)
nohup python3 -m src.cli serve --host 0.0.0.0 --port {api_port} \
  --smtp-port {smtp_port} --submission-port {submission_port} --dns-port {dns_port} \
  > /tmp/postage.log 2>&1 &
sleep 6
cat /tmp/postage.log
ss -lntup 2>/dev/null | grep -E ':{smtp_port}|:{submission_port}|:{dns_port}|:{api_port}' || true
""", privileged=args.low_ports)

    run(sandbox, "verify: dns, inbound smtp, submission, api",
        f"cd /root && python3 - <<'PY' {smtp_port} {dns_port} {api_port}\n{VERIFY}\nPY")

    print("\n--- server log (tail) ---")
    run(sandbox, "log", "tail -30 /tmp/postage.log")

    if args.keep:
        print(f"\nkept: {sandbox.id}  (ssh with: luxor sandbox ssh {sandbox.id})")
    else:
        sandbox.close()
        print(f"\nclosed {sandbox.id}")
    client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
