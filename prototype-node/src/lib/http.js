/**
 * Tiny zero-dependency router + JSON helpers.
 */
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';

export class ApiError extends Error {
  constructor(status, code, message, detail) {
    super(message);
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export const bad = (msg, detail) => new ApiError(400, 'invalid_request', msg, detail);
export const unauth = (msg = 'Missing or invalid API key') => new ApiError(401, 'unauthorized', msg);
export const forbidden = (msg, detail) => new ApiError(403, 'forbidden', msg, detail);
export const notFound = (msg = 'Not found') => new ApiError(404, 'not_found', msg);
export const conflict = (msg, detail) => new ApiError(409, 'conflict', msg, detail);

export function router() {
  const routes = [];
  const add = (method, pattern, handler, opts = {}) => {
    const keys = [];
    const regex = new RegExp(
      '^' + pattern.replace(/\/:([A-Za-z0-9_]+)/g, (_, k) => { keys.push(k); return '/([^/]+)'; }) + '$'
    );
    routes.push({ method, regex, keys, handler, opts, pattern });
  };
  return {
    get: (p, h, o) => add('GET', p, h, o),
    post: (p, h, o) => add('POST', p, h, o),
    put: (p, h, o) => add('PUT', p, h, o),
    patch: (p, h, o) => add('PATCH', p, h, o),
    delete: (p, h, o) => add('DELETE', p, h, o),
    match(method, pathname) {
      for (const r of routes) {
        if (r.method !== method) continue;
        const m = pathname.match(r.regex);
        if (!m) continue;
        const params = {};
        r.keys.forEach((k, i) => { params[k] = decodeURIComponent(m[i + 1]); });
        return { route: r, params };
      }
      return null;
    },
    list: () => routes.map((r) => `${r.method} ${r.pattern}`),
  };
}

async function readBody(req) {
  if (req.method === 'GET' || req.method === 'DELETE') return {};
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 8 * 1024 * 1024) throw bad('Request body too large');
    chunks.push(c);
  }
  if (!chunks.length) return {};
  const raw = Buffer.concat(chunks).toString('utf8');
  const ct = req.headers['content-type'] || '';
  if (ct.includes('application/json') || raw.trim().startsWith('{') || raw.trim().startsWith('[')) {
    try { return JSON.parse(raw); } catch { throw bad('Body is not valid JSON'); }
  }
  return { _raw: raw };
}

export function createPostageServer({ routes, context }) {
  return createServer(async (req, res) => {
    const started = Date.now();
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const requestId = randomUUID();
    res.setHeader('x-postage-request-id', requestId);

    const send = (status, body, headers = {}) => {
      const payload = JSON.stringify(body ?? {}, null, 2);
      res.writeHead(status, {
        'content-type': 'application/json; charset=utf-8',
        'content-length': Buffer.byteLength(payload),
        ...headers,
      });
      res.end(payload);
    };

    try {
      if (url.pathname === '/healthz') return send(200, { ok: true, service: 'postage', at: new Date().toISOString() });

      const hit = routes.match(req.method, url.pathname);
      if (!hit) {
        // helpful 404 with the surface index
        return send(404, {
          error: { code: 'no_route', message: `No route for ${req.method} ${url.pathname}` },
          surfaces: ['/v1/domain-api', '/v1/dns-api', '/v1/mail-api'],
          request_id: requestId,
        });
      }

      const ctx = {
        ...context,
        req,
        res,
        requestId,
        params: hit.params,
        query: Object.fromEntries(url.searchParams.entries()),
        body: await readBody(req),
        headers: req.headers,
      };
      const result = await hit.route.handler(ctx);
      if (res.writableEnded) return;
      const status = result?.__status ?? (req.method === 'POST' ? 201 : 200);
      const body = result?.__status ? result.body : result;
      return send(status, body);
    } catch (err) {
      if (err instanceof ApiError) {
        return send(err.status, {
          error: { code: err.code, message: err.message, detail: err.detail ?? null },
          request_id: requestId,
        });
      }
      console.error('[postage] unhandled', err);
      return send(500, {
        error: { code: 'internal_error', message: err.message },
        request_id: requestId,
      });
    } finally {
      if (process.env.POSTAGE_LOG !== 'off') {
        console.log(`${req.method} ${url.pathname} ${res.statusCode} ${Date.now() - started}ms`);
      }
    }
  });
}

export const ok = (body) => ({ __status: 200, body });
export const created = (body) => ({ __status: 201, body });
export const accepted = (body) => ({ __status: 202, body });
export const noContent = () => ({ __status: 204, body: {} });
