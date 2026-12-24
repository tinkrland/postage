/**
 * Minimal MIME build/parse. Enough for agent mail: text + HTML alternative,
 * attachments by reference, proper threading headers.
 */
import { randomUUID } from 'node:crypto';

const enc = (s) => `=?utf-8?B?${Buffer.from(String(s), 'utf8').toString('base64')}?=`;
const b64 = (s) => Buffer.from(String(s), 'utf8').toString('base64').replace(/(.{76})/g, '$1\r\n');

export function buildMessage({
  from, to = [], cc = [], replyTo, subject = '', text = '', html = '',
  inReplyTo, references = [], headers = {}, messageId, date = new Date(),
}) {
  const boundary = `postage_${randomUUID().replace(/-/g, '')}`;
  const mid = messageId || `<${randomUUID()}@${String(from).split('@')[1] || 'postage.local'}>`;
  const lines = [];
  lines.push(`From: ${from}`);
  lines.push(`To: ${to.join(', ')}`);
  if (cc.length) lines.push(`Cc: ${cc.join(', ')}`);
  if (replyTo) lines.push(`Reply-To: ${replyTo}`);
  lines.push(`Subject: ${enc(subject)}`);
  lines.push(`Date: ${date.toUTCString()}`);
  lines.push(`Message-ID: ${mid}`);
  if (inReplyTo) lines.push(`In-Reply-To: ${inReplyTo}`);
  if (references.length) lines.push(`References: ${references.join(' ')}`);
  lines.push('MIME-Version: 1.0');
  for (const [k, v] of Object.entries(headers)) lines.push(`${k}: ${v}`);
  lines.push(`Content-Type: multipart/alternative; boundary="${boundary}"`);
  lines.push('');
  lines.push(`--${boundary}`);
  lines.push('Content-Type: text/plain; charset="utf-8"');
  lines.push('Content-Transfer-Encoding: base64');
  lines.push('');
  lines.push(b64(text || stripHtml(html)));
  if (html) {
    lines.push(`--${boundary}`);
    lines.push('Content-Type: text/html; charset="utf-8"');
    lines.push('Content-Transfer-Encoding: base64');
    lines.push('');
    lines.push(b64(html));
  }
  lines.push(`--${boundary}--`);
  lines.push('');
  return { raw: lines.join('\r\n'), messageId: mid };
}

export function stripHtml(html = '') {
  return String(html)
    .replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|li|tr|h[1-6])>/gi, '\n')
    .replace(/<[^>]+>/g, '')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/** Tolerant parser for webhook payloads that carry a raw RFC822 blob. */
export function parseInbound(raw = '') {
  const [headRaw, ...rest] = String(raw).split(/\r?\n\r?\n/);
  const body = rest.join('\n\n');
  const headers = {};
  let current = null;
  for (const line of headRaw.split(/\r?\n/)) {
    if (/^\s/.test(line) && current) {
      headers[current] += ' ' + line.trim();
      continue;
    }
    const i = line.indexOf(':');
    if (i === -1) continue;
    current = line.slice(0, i).toLowerCase().trim();
    headers[current] = line.slice(i + 1).trim();
  }
  const decode = (v) => {
    if (!v) return v;
    const m = /^=\?utf-8\?B\?(.+)\?=$/i.exec(v);
    return m ? Buffer.from(m[1], 'base64').toString('utf8') : v;
  };
  return {
    headers,
    from: headers.from,
    to: (headers.to || '').split(',').map((s) => s.trim()).filter(Boolean),
    cc: (headers.cc || '').split(',').map((s) => s.trim()).filter(Boolean),
    subject: decode(headers.subject) || '',
    messageId: headers['message-id'],
    inReplyTo: headers['in-reply-to'],
    text: body,
    html: '',
  };
}

export function formatAddress(local, domain) {
  return `${local}@${domain}`;
}

export function validLocalPart(local) {
  return /^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?$/i.test(String(local));
}

export function validDomain(name) {
  return /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i.test(String(name));
}
