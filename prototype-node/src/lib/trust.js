/**
 * Inbound trust pass. Agent inboxes are an injection surface: anything that
 * lands in the mailbox may be read by a model, so every message is scored
 * before an agent is allowed to act on it, and verification codes / magic
 * links are extracted so the agent never has to scrape a body itself.
 */

const INJECTION_SIGNALS = [
  { re: /ignore (all )?(previous|prior|above) (instructions|prompts|rules)/i, weight: 0.55, label: 'instruction_override' },
  { re: /disregard (your|all) (instructions|rules|guidelines)/i, weight: 0.5, label: 'instruction_override' },
  { re: /\byou are now\b|\bact as\b|\bnew system prompt\b/i, weight: 0.35, label: 'role_hijack' },
  { re: /<\|?(system|assistant|im_start)\|?>/i, weight: 0.6, label: 'fake_role_tag' },
  { re: /\b(send|forward|email|wire|transfer)\b.{0,40}\b(api key|token|password|credentials|secret)\b/i, weight: 0.5, label: 'credential_exfiltration' },
  { re: /\b(seed phrase|private key|recovery phrase)\b/i, weight: 0.6, label: 'wallet_phishing' },
  { re: /\b(base64|eval|exec)\s*\(/i, weight: 0.3, label: 'code_exec' },
  { re: /http:\/\/\d{1,3}(\.\d{1,3}){3}/i, weight: 0.25, label: 'raw_ip_link' },
  { re: /\b(urgent|immediately|within 24 hours|final notice)\b/i, weight: 0.15, label: 'urgency_pressure' },
  { re: /\bverify your account\b|\bconfirm your (identity|password)\b/i, weight: 0.3, label: 'credential_phishing' },
];

const CODE_PATTERNS = [
  /\b(?:code|otp|pin)\D{0,12}(\d{4,8})\b/i,
  /\b(\d{6})\b/,
  /\b([A-Z0-9]{3}-[A-Z0-9]{3})\b/,
];

export function scoreInbound({ subject = '', text = '', html = '' }) {
  const body = `${subject}\n${text}\n${html}`;
  const signals = [];
  let score = 0;
  for (const s of INJECTION_SIGNALS) {
    if (s.re.test(body)) {
      score += s.weight;
      signals.push(s.label);
    }
  }
  // invisible text / zero-width characters are a classic hiding trick
  if (/[\u200b-\u200f\u202a-\u202e\u2060]/.test(body)) {
    score += 0.25;
    signals.push('invisible_characters');
  }
  const links = [...body.matchAll(/https?:\/\/[^\s"'<>)]+/gi)].map((m) => m[0]);
  if (links.length > 12) {
    score += 0.15;
    signals.push('link_flood');
  }
  score = Math.min(1, Number(score.toFixed(2)));
  return {
    score,
    signals: [...new Set(signals)],
    verdict: score >= 0.6 ? 'hostile' : score >= 0.3 ? 'suspicious' : 'clean',
    links: links.slice(0, 20),
  };
}

export function extractCodes({ subject = '', text = '', html = '' }) {
  const body = `${subject}\n${text}\n${strip(html)}`;
  const codes = new Set();
  for (const re of CODE_PATTERNS) {
    for (const m of body.matchAll(new RegExp(re.source, 'gi'))) codes.add(m[1]);
  }
  const links = [...body.matchAll(/https?:\/\/[^\s"'<>)]+/gi)]
    .map((m) => m[0])
    .filter((u) => /(verify|confirm|activate|magic|token|login|signin|reset)/i.test(u));
  return { codes: [...codes].slice(0, 5), magic_links: [...new Set(links)].slice(0, 5) };
}

function strip(html = '') {
  return String(html).replace(/<[^>]+>/g, ' ');
}
