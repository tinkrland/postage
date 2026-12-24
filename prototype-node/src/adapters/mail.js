/**
 * Mail transports.
 *
 * Inbound has three shapes:
 *   - route   : provider hands us the message (Cloudflare Email Worker webhook)
 *   - forward : registrar catch-all forwards to a real inbox (free path)
 *   - pull    : we fetch from a BYO mailbox over IMAP/API (Gmail insert path)
 *
 * Outbound has two shapes:
 *   - managed : a sending provider we control (Resend, Cloudflare Email Service)
 *   - byo_smtp: the owner's own Gmail/Outlook account sending as the domain
 */
import net from 'node:net';
import tls from 'node:tls';
import { fetchJson, simulate } from './simulate.js';
import { buildMessage } from '../lib/mime.js';

/* ------------------------------------------------------------------ *
 * Raw SMTP client. No nodemailer, no dependencies. Handles implicit TLS
 * (465) and STARTTLS (587), AUTH PLAIN and AUTH LOGIN.
 * ------------------------------------------------------------------ */
export async function smtpSend({
  host, port = 587, secure = false, user, pass, raw, from, to, timeoutMs = 20000,
}) {
  return new Promise((resolve, reject) => {
    let socket;
    let buffer = '';
    let settled = false;
    const log = [];

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      try { socket?.destroy(); } catch { /* ignore */ }
      err ? reject(err) : resolve(val);
    };

    const timer = setTimeout(() => finish(new Error('SMTP timeout')), timeoutMs);

    const onData = (chunk) => {
      buffer += chunk.toString('utf8');
      if (!/\r?\n$/.test(buffer)) return;
      const reply = buffer;
      buffer = '';
      const code = Number(reply.slice(0, 3));
      log.push(reply.trim());
      step(code, reply);
    };

    const attach = (s) => {
      s.setEncoding('utf8');
      s.on('data', onData);
      s.on('error', (e) => { clearTimeout(timer); finish(e); });
    };

    const write = (line) => socket.write(line + '\r\n');

    let state = 0;
    const step = (code, reply) => {
      try {
        if (code >= 400) return finish(new Error(`SMTP ${code}: ${reply.trim()}`));
        switch (state) {
          case 0: // greeting
            state = 1;
            write('EHLO postage.local');
            break;
          case 1: // EHLO response
            if (!secure && port !== 465) {
              state = 2;
              write('STARTTLS');
            } else {
              state = 3;
              write('AUTH LOGIN');
            }
            break;
          case 2: { // STARTTLS accepted
            state = 3;
            const secured = tls.connect({ socket, servername: host }, () => {
              socket = secured;
              attach(secured);
              write('EHLO postage.local');
            });
            secured.on('error', (e) => finish(e));
            state = 21; // wait for second EHLO
            break;
          }
          case 21:
            state = 3;
            write('AUTH LOGIN');
            break;
          case 3:
            state = 4;
            write(Buffer.from(user).toString('base64'));
            break;
          case 4:
            state = 5;
            write(Buffer.from(pass).toString('base64'));
            break;
          case 5: // auth ok
            state = 6;
            write(`MAIL FROM:<${from}>`);
            break;
          case 6:
            state = 7;
            write(`RCPT TO:<${to[0]}>`);
            break;
          case 7:
            state = 8;
            write('DATA');
            break;
          case 8:
            state = 9;
            socket.write(raw.replace(/\r?\n\./g, '\r\n..') + '\r\n.\r\n');
            break;
          case 9:
            state = 10;
            write('QUIT');
            break;
          default:
            clearTimeout(timer);
            finish(null, { ok: true, transcript: log.slice(-4) });
        }
      } catch (e) {
        clearTimeout(timer);
        finish(e);
      }
    };

    socket = secure || port === 465
      ? tls.connect({ host, port, servername: host }, () => attach(socket))
      : net.connect({ host, port }, () => attach(socket));
    socket.on('error', (e) => { clearTimeout(timer); finish(e); });
    if (secure || port === 465) attach(socket);
  });
}

/* ------------------------------- outbound ------------------------------- */

export function outboundTransport(kind, creds = null) {
  switch (kind) {
    case 'gmail_smtp':
      return byoSmtp({ host: 'smtp.gmail.com', port: 587, secure: false, creds, label: 'gmail_smtp' });
    case 'outlook_smtp':
      return byoSmtp({ host: 'smtp-mail.outlook.com', port: 587, secure: false, creds, label: 'outlook_smtp' });
    case 'resend':
      return resend(creds);
    case 'cloudflare_email':
      return cloudflareEmail(creds);
    default:
      return managedSimulated(kind);
  }
}

function byoSmtp({ host, port, secure, creds, label }) {
  const live = Boolean(creds?.user && creds?.pass);
  return {
    id: label,
    live,
    kind: 'byo_smtp',
    // Gmail send-as requires the From to be a verified alias on the account.
    requires_verified_alias: true,
    daily_limit: creds?.dailyLimit ?? (label === 'gmail_smtp' ? 500 : 300),
    async send({ from, to, cc, subject, text, html, headers, inReplyTo }) {
      const { raw, messageId } = buildMessage({ from, to, cc, subject, text, html, headers, inReplyTo });
      if (!live) {
        return { ok: true, mode: 'simulate', message_id: messageId, transport: label, envelope_from: from };
      }
      await smtpSend({ host, port, secure, user: creds.user, pass: creds.pass, raw, from, to });
      return { ok: true, mode: 'live', message_id: messageId, transport: label };
    },
  };
}

function resend(creds) {
  const live = Boolean(creds?.apiKey);
  return {
    id: 'resend',
    live,
    kind: 'managed',
    requires_verified_alias: false,
    async send({ from, to, cc, subject, text, html, headers, inReplyTo }) {
      const { raw, messageId } = buildMessage({ from, to, cc, subject, text, html, headers, inReplyTo });
      if (!live) return { ok: true, mode: 'simulate', message_id: messageId, transport: 'resend' };
      const { json } = await fetchJson('https://api.resend.com/emails', {
        method: 'POST',
        headers: { authorization: `Bearer ${creds.apiKey}` },
        body: { from, to, cc, subject, text, html, headers },
      });
      return { ok: true, mode: 'live', message_id: json?.id ?? messageId, transport: 'resend', raw_bytes: raw.length };
    },
  };
}

function cloudflareEmail(creds) {
  const live = Boolean(creds?.accountId && creds?.apiToken);
  return {
    id: 'cloudflare_email',
    live,
    kind: 'managed',
    requires_verified_alias: false,
    async send({ from, to, cc, subject, text, html, headers }) {
      const { messageId } = buildMessage({ from, to, cc, subject, text, html, headers });
      if (!live) return { ok: true, mode: 'simulate', message_id: messageId, transport: 'cloudflare_email' };
      const { json } = await fetchJson(
        `https://api.cloudflare.com/client/v4/accounts/${creds.accountId}/email/sending/send`,
        {
          method: 'POST',
          headers: { authorization: `Bearer ${creds.apiToken}` },
          body: { from, to: [to[0]], subject, text, html },
        }
      );
      return { ok: true, mode: 'live', message_id: json?.result?.id ?? messageId, transport: 'cloudflare_email' };
    },
  };
}

function managedSimulated(kind) {
  return {
    id: kind,
    live: false,
    kind: 'managed',
    requires_verified_alias: false,
    async send({ from, to, subject }) {
      const { messageId } = buildMessage({ from, to, subject });
      return { ok: true, mode: 'simulate', message_id: messageId, transport: kind };
    },
  };
}

/* ------------------------------- inbound -------------------------------- */

/**
 * How mail reaches a postage address for a given domain mode.
 *   managed       -> provider webhook / Email Worker
 *   forward_only  -> registrar catch-all forwards to a personal inbox
 *   byo_dns       -> customer's own MX, we only learn about mail via API ingest
 */
export function inboundPlan({ mode, registrar, dnsProvider }) {
  if (mode === 'forward_only') {
    return {
      strategy: 'registrar_forward',
      steps: [
        'enable catch-all forwarding at the registrar (free on Spaceship, 20 free addresses on Porkbun)',
        'point the catch-all at the owner personal inbox',
        'postage reads that inbox through the Gmail API and files each message against the agent',
      ],
      outbound: 'byo_smtp',
      cost: 'free apart from the domain',
    };
  }
  if (dnsProvider === 'cloudflare') {
    return {
      strategy: 'cloudflare_email_routing',
      steps: [
        'enable Email Routing on the zone',
        'add the destination address and confirm the verification email',
        'set the catch-all action to the postage Email Worker',
        'worker posts each message to /v1/mail-api/ingest/cloudflare',
      ],
      outbound: 'cloudflare_email',
      cost: 'free inbound routing, sending needs the Workers paid plan',
    };
  }
  return {
    strategy: 'managed_mx',
    steps: [
      'write the postage MX record for the agent subdomain',
      'publish SPF, DKIM and DMARC for the domain',
      'inbound arrives at the managed inbound endpoint and is delivered over webhook',
    ],
    outbound: 'managed',
    cost: 'per-inbox pricing',
  };
}

export const inboundSimulate = {
  delivery({ to, subject }) {
    return {
      ok: true,
      mode: 'simulate',
      delivered_to: to,
      subject,
      provider_ref: simulate.opId('inbound'),
    };
  },
};

/**
 * Gmail insert: this is the piece that replaces POP fetch, which Google is
 * removing on the web in January 2027. Mail that a registrar forwards to the
 * owner's Gmail is also filed against the agent by inserting a copy here.
 */
export function gmailInsert(creds) {
  const live = Boolean(creds?.accessToken);
  return {
    id: 'gmail_insert',
    live,
    async insert({ raw }) {
      if (!live) return { ok: true, mode: 'simulate', id: simulate.opId('gmail') };
      const encoded = Buffer.from(raw).toString('base64url');
      const { json } = await fetchJson(
        'https://gmail.googleapis.com/gmail/v1/users/me/messages/import',
        {
          method: 'POST',
          headers: { authorization: `Bearer ${creds.accessToken}` },
          body: { raw: encoded },
        }
      );
      return { ok: true, mode: 'live', id: json?.id, threadId: json?.threadId };
    },
  };
}
