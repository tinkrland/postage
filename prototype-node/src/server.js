import { router, createPostageServer } from './lib/http.js';
import { domainRoutes } from './routes/domain-api.js';
import { dnsRoutes } from './routes/dns-api.js';
import { mailRoutes } from './routes/mail-api.js';

export function buildRoutes() {
  const r = router();
  for (const [method, path, handler] of [...domainRoutes, ...dnsRoutes, ...mailRoutes]) {
    r[method.toLowerCase()](path, handler);
  }
  return r;
}

export function createApp({ db, tenantId }) {
  const routes = buildRoutes();
  return { server: createPostageServer({ routes, context: { db, tenantId } }), routes };
}
