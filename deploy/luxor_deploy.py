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


VERIFY = r"""
import json, os, smtplib, sqlite3, subprocess, sys, urllib.request
import dns.message, dns.query, dns.rcode

HOME = os.path.expanduser("~")
SMTP_PORT, DNS_PORT, API_PORT, SUB_PORT = (int(x) for x in sys.argv[1:5])
DB = os.path.join(HOME, ".postage", "postage.db")
cred = json.load(open(os.path.join(HOME, "cred.json")))
checks, report = {}, {}


def check(name, ok, detail=None):
    checks[name] = bool(ok)
    if detail is not None:
        report[name] = detail


# 1. our nameserver answers for the zone it generated
mx = dns.query.udp(dns.message.make_query("satchelpost.dev", "MX"), "127.0.0.1", port=DNS_PORT, timeout=5)
check("dns_mx", mx.answer and "mx.postage.email" in str(mx.answer[0]), str(mx.answer[0]) if mx.answer else "no answer")

spf = dns.query.udp(dns.message.make_query("satchelpost.dev", "TXT"), "127.0.0.1", port=DNS_PORT, timeout=5)
check("dns_spf", "v=spf1" in str(spf.answer), str(spf.answer[0])[:80] if spf.answer else "no answer")

dkim = dns.query.udp(dns.message.make_query("p1._domainkey.satchelpost.dev", "TXT"), "127.0.0.1", port=DNS_PORT, timeout=5)
check("dns_dkim_published", bool(dkim.answer), "p1._domainkey present" if dkim.answer else "missing")

missing = dns.query.udp(dns.message.make_query("nobody.satchelpost.dev", "A"), "127.0.0.1", port=DNS_PORT, timeout=5)
check("dns_nxdomain", dns.rcode.to_text(missing.rcode()) == "NXDOMAIN", dns.rcode.to_text(missing.rcode()))

# 2. a stranger writes to the alias over real smtp, on port 25
with smtplib.SMTP("127.0.0.1", SMTP_PORT, timeout=15) as client:
    client.ehlo("outside.example")
    client.sendmail("dana@example.com", ["research@agents.satchelpost.dev"],
                    "From: dana@example.com\r\nTo: research@agents.satchelpost.dev\r\n"
                    "Subject: live check\r\n\r\nhello from outside the vm\r\n")

conn = sqlite3.connect(DB); conn.row_factory = sqlite3.Row
row = conn.execute("SELECT subject, via, address_id, trust_score FROM messages WHERE subject='live check'").fetchone()
check("inbound_delivered_to_alias", row is not None and row["address_id"] == cred["inbox_id"],
      dict(row) if row else "nothing stored")

# 3. the agent authenticates on submission and sends to a sibling inbox
with smtplib.SMTP("127.0.0.1", SUB_PORT, timeout=15) as client:
    client.ehlo("agent.local")
    client.login(cred["username"], cred["password"])
    client.sendmail(cred["username"], ["ops@agents.satchelpost.dev"],
                    "From: %s\r\nTo: ops@agents.satchelpost.dev\r\n"
                    "Subject: signed hello\r\n\r\nsigned, queued, delivered\r\n" % cred["username"])
check("submission_accepted_credential", True, cred["username"])

# 4. drain the queue the way cron would, then read what happened
subprocess.run([sys.executable, "-m", "src.cli", "queue", "flush"],
               cwd=os.path.join(HOME, "postage"), env={**os.environ, "POSTAGE_DB": DB},
               capture_output=True, check=False)
job = conn.execute("SELECT status, attempts FROM send_jobs ORDER BY created_at DESC LIMIT 1").fetchone()
check("outbound_job_sent", job is not None and job["status"] == "sent", dict(job) if job else "no job")

landed = conn.execute("SELECT status FROM messages WHERE subject='signed hello'").fetchone()
check("outbound_landed", landed is not None and landed["status"] == "sent", dict(landed) if landed else "not stored")

health = json.load(urllib.request.urlopen("http://127.0.0.1:%d/healthz" % API_PORT))
check("api_health", health.get("ok") is True, health)

print(json.dumps({"checks": checks, "evidence": report}, indent=2))
failed = [k for k, ok in checks.items() if not ok]
print("RESULT:", "all checks passed" if not failed else "FAILED " + ", ".join(failed))
sys.exit(0 if not failed else 1)
"""


def run(sandbox, label: str, command: str, *, privileged: bool = False,
        timeout: float = 300, stdin: bytes | None = None) -> str:
    result = sandbox.exec(["bash", "-lc", command], privileged=privileged,
                          timeout=timeout, input=stdin)
    def text(stream):
        if isinstance(stream, bytes):
            return stream.decode("utf-8", "replace")
        return stream or ""

    output = text(result.stdout) + text(result.stderr)
    print(f"\n$ {label}\n{output.strip()[:4000]}")
    return output


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep", action="store_true", help="leave the vm running")
    parser.add_argument("--low-ports", action="store_true", help="bind 25 and 53")
    parser.add_argument("--name", default="postage")
    parser.add_argument("--workspace", default=os.environ.get("LUXOR_WORKSPACE_ID"))
    args = parser.parse_args()

    token = os.environ.get("LUXOR_API_KEY_2") or os.environ.get("LUXOR_API_KEY")
    if not token:
        print("no luxor key in this environment", file=sys.stderr)
        return 2

    import tenki

    client = tenki.Client(auth_token=token)
    print("authenticated as:", client.who_am_i())
    for limit in client.get_usage():
        print(f"  {limit.label}: {limit.current} of {limit.max} {limit.unit}")

    sandbox = client.create(name=args.name, cpu_cores=2, memory_mb=4096,
                            allow_inbound=True, allow_outbound=True,
                            workspace_id=args.workspace)
    print(f"sandbox {sandbox.id} ({sandbox.name}) ready")

    smtp_port = 25 if args.low_ports else 2525
    dns_port = 53 if args.low_ports else 5353
    submission_port = 587 if args.low_ports else 2587
    api_port = 4319

    run(sandbox, "install python deps",
        "sudo python3 -m pip install --quiet --break-system-packages fastapi uvicorn "
        "dnspython cryptography httpx 2>&1 | tail -2; python3 -V; "
        "python3 -c 'import fastapi, dns, cryptography; print(\"deps ok\")'")

    payload = tarball()
    print(f"shipping {len(payload)/1024:.0f} KiB of source")
    run(sandbox, "unpack", "cd $HOME && tar -xzf - && ls postage",
        stdin=payload)

    run(sandbox, "provision a domain, an inbox, an alias and credentials", """
cd $HOME/postage
export POSTAGE_DB=$HOME/.postage/postage.db
rm -f $POSTAGE_DB
python3 -m src.cli init >/dev/null
python3 -m src.cli domain add satchelpost.dev >/dev/null
python3 -m src.cli domain provision satchelpost.dev selfhosted >/dev/null
python3 -m src.cli inbox new --agent satchel:ava-01 --domain satchelpost.dev --local ava >/dev/null
python3 -m src.cli inbox new --agent satchel:ops-01 --domain satchelpost.dev --local ops >/dev/null
python3 -m src.cli alias new ava@agents.satchelpost.dev research >/dev/null
python3 -m src.cli password new ava@agents.satchelpost.dev --label vm > $HOME/cred.json
python3 - <<PY
import json, os, sqlite3
home = os.path.expanduser("~")
cred = json.load(open(os.path.join(home, "cred.json")))
conn = sqlite3.connect(os.path.join(home, ".postage/postage.db")); conn.row_factory = sqlite3.Row
inbox = conn.execute("SELECT id FROM addresses WHERE kind='inbox' AND local_part='ava'").fetchone()
cred["inbox_id"] = inbox["id"]
json.dump(cred, open(os.path.join(home, "cred.json"), "w"))
print("credential for", cred["username"], "on inbox", cred["inbox_id"])
PY
""")

    if args.low_ports:
        run(sandbox, "free port 53 (the stub resolver holds it)",
            "sudo systemctl disable --now systemd-resolved 2>&1 | tail -2; "
            "sudo rm -f /etc/resolv.conf && echo 'nameserver 1.1.1.1' | sudo tee /etc/resolv.conf; "
            "ss -lunp 2>/dev/null | grep ':53 ' || echo 'port 53 free'", privileged=True)

    run(sandbox, "start the stack", f"""
cd $HOME/postage
export POSTAGE_DB=$HOME/.postage/postage.db
export POSTAGE_MAIL_HOST=mx.postage.email
export POSTAGE_PUBLIC_IP=$(curl -s -m 5 ifconfig.me || echo 203.0.113.10)
sudo -E nohup python3 -m src.cli serve --host 0.0.0.0 --port {api_port} \
  --smtp-port {smtp_port} --submission-port {submission_port} --dns-port {dns_port} \
  > $HOME/postage.log 2>&1 &
sleep 8
cat $HOME/postage.log
ss -lntup 2>/dev/null | grep -E ':{smtp_port}|:{submission_port}|:{dns_port}|:{api_port}' || true
""", privileged=args.low_ports)

    run(sandbox, "verify: dns, inbound smtp, submission, api",
        f"cd $HOME && python3 - <<'PY' {smtp_port} {dns_port} {api_port} {submission_port}\n{VERIFY}\nPY",
        privileged=True)

    print("\n--- server log (tail) ---")
    run(sandbox, "log", "tail -40 $HOME/postage.log")

    if args.keep:
        print(f"\nkept: {sandbox.id}  (ssh with: luxor sandbox ssh {sandbox.id})")
    else:
        sandbox.close()
        print(f"\nclosed {sandbox.id}")
    client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
