// Local control API + static web UI. Bound to loopback only. Every /api call must carry
// the per-install token (injected into the served UI page) and a loopback Host header,
// which blocks CSRF from web pages and DNS-rebinding attacks.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { RR_TYPES } from '../rules/parser.js';
import { GROUPS } from '../filters/catalog.js';
import { buildQuery, parse, summarizeAnswers, RCODE_NAMES } from '../dns/packet.js';
import { Upstream } from '../dns/upstream.js';
import { PRESETS, URL_TRACKING_FILTER_ID } from '../privacy.js';
import { appState, appPatch } from '../apps.js';
import { collectDiagnostics } from '../diagnostics.js';
import { makeBackup, restoreBackup } from '../backup.js';
import { brokenSitePatch, hideSitePatch, removeHide, siteHost, siteReport } from '../sites.js';
import { installCertificate } from '../certsetup.js';
import { runSelfTest } from '../selftest.js';
import { logger } from '../log.js';

const log = logger('api');
const RAW = Symbol('raw response'); // handler result carrying a file instead of JSON
const UI_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'ui');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };

function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}

function readBody(req, limit = 32 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(httpError(413, 'body too large')); req.destroy(); }
      else chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(httpError(400, 'invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

export class ApiServer {
  constructor(app) {
    this.app = app;
    this.server = null;
    this.port = null;
    this.token = this.loadToken();
    this.routes = this.buildRoutes();
  }

  loadToken() {
    const file = path.join(this.app.dataDir, 'api-token');
    try {
      return fs.readFileSync(file, 'utf8').trim();
    } catch {
      const t = crypto.randomBytes(24).toString('hex');
      fs.writeFileSync(file, t);
      return t;
    }
  }

  buildRoutes() {
    this.seen = new Map();
    const app = this.app;
    const S = () => app.settings.get();
    const listKey = (t) => {
      if (t !== 'allowlist' && t !== 'blocklist') throw httpError(404, 'unknown list');
      return t;
    };
    return [
      ['GET', '/api/status', () => app.status()],
      ['GET', '/api/notifications', (_b, _p, q) => app.notifications.since(Number(q.get('since')) || 0)],
      // One-click "block YouTube and in-page ads" for installs whose setup skipped it.
      ['POST', '/api/https/setup', async () => {
        const thumbprint = await installCertificate({ dataDir: app.dataDir, coreBinary: app.core.binary() });
        app.settings.update({ https: { enabled: true, driver: { enabled: true, mode: 'selected' } } });
        return { ok: true, thumbprint };
      }],
      ['GET', '/api/selftest', () => runSelfTest(app)],
      ['POST', '/api/gaming', (b) => app.setGaming(b)],
      ['POST', '/api/gaming/forget', (b) => { app.forgetGame(b.exe); return app.gamingState(); }],
      ['GET', '/api/updates', () => app.updateState()],
      ['POST', '/api/updates/check', () => { app.requestUpdate('check'); return { ok: true }; }],
      ['POST', '/api/updates/install', () => { app.requestUpdate('install'); return { ok: true }; }],
      ['GET', '/api/sites/broken', () => ({ sites: S().filtering.brokenSites })],
      ['POST', '/api/sites/broken', (b) => {
        const host = siteHost(b.host);
        app.settings.update(brokenSitePatch(S(), host, b.broken !== false));
        if (b.broken !== false) app.refreshListsFor(host);
        return { host, broken: b.broken !== false, sites: S().filtering.brokenSites };
      }],
      // Hiding AdHush on single sites. ready: false means web filtering or its ad lists are off.
      ['GET', '/api/sites/hide', () => ({ all: S().https.hideFromSites, sites: S().https.hideSites, ready: app.canHide() })],
      ['POST', '/api/sites/hide', (b) => {
        const host = siteHost(b.host);
        app.settings.update(hideSitePatch(S(), host, b.hide !== false));
        if (b.hide !== false) app.refreshListsFor(host);
        return { host, sites: S().https.hideSites };
      }],
      // Undo one element blocked with the picker.
      ['POST', '/api/rules/remove-hide', (b) => {
        app.settings.update({ filtering: { userRules: removeHide(S().filtering.userRules, String(b.host), String(b.selector)) } });
        return { ok: true };
      }],
      // Addresses the browser extension saw a site's pages contact: DNS alone can't tell who asked.
      // Kept in memory only, for the report below.
      ['POST', '/api/sites/seen', (b) => {
        const host = siteHost(b.host);
        const hosts = (Array.isArray(b.hosts) ? b.hosts : []).map(String).filter((h) => /^[a-z0-9.-]{1,253}$/.test(h)).slice(0, 300);
        this.seen.delete(host);
        this.seen.set(host, hosts);
        if (this.seen.size > 50) this.seen.delete(this.seen.keys().next().value);
        return { ok: true };
      }],
      ['GET', '/api/sites/report', async (b, p, q) => {
        const host = siteHost(q.get('host'));
        const items = app.core.child ? JSON.parse(await app.core.call('GET', `/log?limit=2000&page=${host}`)).items : [];
        const lists = app.listsOf(items.map((e) => e.rule));
        const check = (name) => {
          const r = app.engine.match(name);
          return { name, action: r.action, rule: r.rule?.text || null, filterName: r.rule ? app.filterName(r.rule.filterId) : null };
        };
        return {
          ...siteReport({ host, items, dns: this.seen.get(host) || [], listOf: (r) => lists.get(r) || null, check }),
          fromExtension: this.seen.has(host), webFiltering: S().https.enabled,
          elements: S().filtering.userRules.split(/\r?\n/).filter((l) => l.includes('##') && !l.startsWith('!') && l.split('##')[0].split(',').some((d) => { const x = d.trim().replace(/^www\./, ''); return x && (host === x || host.endsWith('.' + x)); })),
        };
      }],
      ['GET', '/api/diagnostics', () => ({
        [RAW]: true, type: 'application/zip', body: collectDiagnostics(app),
        filename: `AdHush-logs-${new Date().toISOString().slice(0, 16).replace(/[T:]/g, '-')}.zip`,
      })],      ['GET', '/api/networks', async () => ({ current: await app.networks.names({ fresh: true }), excluded: app.settings.get().system.excludedNetworks, active: app.onExcludedNetwork })],
      ['GET', '/api/backup', () => ({
        [RAW]: true, type: 'application/json', body: Buffer.from(JSON.stringify(makeBackup(app), null, 2)),
        filename: `AdHush-backup-${new Date().toISOString().slice(0, 10)}.json`,
      })],
      ['POST', '/api/backup/restore', (b) => restoreBackup(app, b)],
      ['POST', '/api/protection', (b) => {
        app.settings.update({ protection: { enabled: !!b.enabled, pausedUntil: 0 } });
        return app.status().protection;
      }],
      ['POST', '/api/protection/pause', (b) => {
        const minutes = Number(b.minutes);
        if (!(minutes > 0 && minutes <= 24 * 60)) throw httpError(400, 'minutes must be 1..1440');
        app.settings.update({ protection: { enabled: true, pausedUntil: Date.now() + minutes * 60000 } });
        return app.status().protection;
      }],
      ['GET', '/api/settings', () => S()],
      ['PATCH', '/api/settings', (b) => {
        delete b.schemaVersion;
        app.settings.update(b);
        return S();
      }],
      // Older names for the backup routes (0.3 and earlier); files exported then still restore.
      ['GET', '/api/settings/export', () => makeBackup(app)],
      ['POST', '/api/settings/import', (b) => restoreBackup(app, b)],
      ['POST', '/api/settings/reset', () => {
        const { api } = S();
        app.settings.replace({ api });
        return S();
      }],

      ['GET', '/api/filters', () => ({ groups: GROUPS, filters: app.filters.list(), engine: app.engineInfo })],
      ['POST', '/api/filters', (b) => app.filters.add({ url: String(b.url || '').trim(), name: b.name, scope: b.scope || 'dns' })],
      ['POST', '/api/filters/update', (b) => app.filters.updateAll({ force: !!b.force, ids: b.ids || null })],
      ['PATCH', '/api/filters/:id', async (b, p) => {
        if ('name' in b) app.filters.rename(p.id, b.name);
        if ('enabled' in b) await app.filters.setEnabled(p.id, b.enabled);
        return app.filters.get(p.id);
      }],
      ['DELETE', '/api/filters/:id', (b, p) => { app.filters.remove(p.id); return { ok: true }; }],
      ['GET', '/api/filters/:id/content', (b, p) => ({ text: app.filters.readText(p.id).slice(0, 2 * 1024 * 1024) })],

      ['GET', '/api/rules', () => ({ enabled: S().filtering.userRulesEnabled, text: S().filtering.userRules })],
      ['PUT', '/api/rules', (b) => {
        const patch = {};
        if ('text' in b) patch.userRules = String(b.text);
        if ('enabled' in b) patch.userRulesEnabled = !!b.enabled;
        app.settings.update({ filtering: patch });
        return { enabled: S().filtering.userRulesEnabled, text: S().filtering.userRules };
      }],
      ['POST', '/api/rules/add', (b) => {
        const rule = String(b.rule || '').trim();
        if (!rule) throw httpError(400, 'rule is required');
        const current = S().filtering.userRules;
        const lines = current.split(/\r?\n/);
        if (!lines.includes(rule)) app.settings.update({ filtering: { userRules: (current.trim() ? current.replace(/\s+$/, '') + '\n' : '') + rule } });
        return { ok: true };
      }],

      ['GET', '/api/lists/:type', (b, p) => S().filtering[listKey(p.type)]],
      ['PUT', '/api/lists/:type', (b, p) => {
        const key = listKey(p.type);
        const patch = {};
        if ('enabled' in b) patch.enabled = !!b.enabled;
        if (Array.isArray(b.domains)) {
          patch.domains = b.domains.map((d) => (typeof d === 'string' ? { name: d, enabled: true } : { name: String(d.name), enabled: d.enabled !== false }))
            .map((d) => ({ ...d, name: d.name.trim().toLowerCase() })).filter((d) => d.name);
        }
        app.settings.update({ filtering: { [key]: patch } });
        return S().filtering[key];
      }],

      ['GET', '/api/log', (b, p, q) => {
        const items = app.queryLog.query({ limit: Math.min(1000, Number(q.get('limit')) || 200), search: q.get('search') || '', status: q.get('status') || 'all', sinceId: Number(q.get('sinceId')) || 0 });
        return {
          items: items.map((e) => ({ ...e, filterName: e.filterId === null ? null : app.filterName(e.filterId), company: app.trackers.lookup(e.name)?.company || null })),
          lastId: app.queryLog.seq,
        };
      }],
      ['DELETE', '/api/log', () => { app.queryLog.clear(); return { ok: true }; }],

      ['GET', '/api/stats', (b, p, q) => {
        const hours = { '24h': 24, '7d': 168, '30d': 720 }[q.get('period') || '24h'] || 24;
        const sum = app.stats.summary(hours, Date.now(), (host) => app.trackers.lookup(host));
        sum.trackerDb = app.trackers.info();
        sum.byFilter = sum.byFilter.map((x) => ({ ...x, filter: app.filterName(Number(x.name)) }));
        return sum;
      }],
      ['DELETE', '/api/stats', () => { app.stats.clear(); return { ok: true }; }],

      ['GET', '/api/check', (b, p, q) => {
        const name = (q.get('name') || '').trim().toLowerCase();
        if (!name) throw httpError(400, 'name is required');
        const qtype = RR_TYPES[(q.get('type') || 'A').toUpperCase()] || 1;
        const r = app.engine.match(name, { qtype });
        const filterId = r.rule?.filterId ?? null;
        return { name, action: r.action, rule: r.rule?.text || null, filterId, filterName: filterId === null ? null : app.filterName(filterId), rewrite: r.rewrite || null };
      }],
      ['POST', '/api/dns/test', async (b) => {
        const spec = String(b.upstream || '').trim();
        if (!spec) throw httpError(400, 'upstream is required');
        const { bootstrap } = S().dns;
        const u = new Upstream(spec, { bootstrap, timeoutMs: 5000 });
        const started = Date.now();
        try {
          const res = parse(await u.exchange(buildQuery('example.org', 1)));
          return { ok: res.rcode === 0, ms: Date.now() - started, rcode: RCODE_NAMES[res.rcode], answers: summarizeAnswers(res) };
        } catch (e) {
          return { ok: false, ms: Date.now() - started, error: e.message };
        } finally {
          u.close();
        }
      }],
      ['POST', '/api/dns/cache/clear', () => { app.cache.clear(); return { ok: true }; }],

      ['POST', '/api/privacy/preset', async (b) => {
        const preset = String(b.preset || '');
        if (!PRESETS[preset]) throw httpError(400, 'preset must be standard, high or extreme');
        app.settings.update({ privacy: { ...structuredClone(PRESETS[preset]), preset, enabled: true } });
        // Stronger presets also strip tracking parameters with the URL-tracking web filter.
        if (preset !== 'standard' && app.filters.get(URL_TRACKING_FILTER_ID)) await app.filters.setEnabled(URL_TRACKING_FILTER_ID, true);
        return S().privacy;
      }],
      ['GET', '/api/privacy/windows', () => app.windowsPrivacy.status(S().privacy.windows)],

      ['GET', '/api/apps', async (b, p, q) => {
        const s = S();
        const [running, installed, coreApps] = await Promise.all([
          app.apps.running(),
          q.get('installed') === '1' ? app.apps.installed() : Promise.resolve(new Map()),
          app.core.child ? app.core.call('GET', '/apps').then((t) => JSON.parse(t).apps).catch(() => ({})) : Promise.resolve({}),
        ]);
        const exes = new Set([
          ...[...running.values()].filter((r) => r.connections > 0).map((r) => r.exe),
          ...installed.keys(), ...Object.keys(coreApps),
          ...s.https.driver.apps, ...s.https.driver.excluded, ...s.apps.bypass, ...s.apps.noHttps,
        ]);
        const apps = [...exes].map((exe) => {
          const r = running.get(exe);
          const i = installed.get(exe);
          const c = coreApps[exe];
          return {
            exe, name: i?.name || exe, publisher: i?.publisher || null, path: r?.path || i?.path || null,
            running: !!r, connections: r?.connections || 0, installed: !!i,
            requests: c?.requests || 0, blocked: c?.blocked || 0, lastSeen: c?.last_seen || null,
            ...appState(s, exe),
          };
        });
        apps.sort((a, b) => b.connections - a.connections || b.requests - a.requests || a.name.localeCompare(b.name));
        return { apps, driver: { enabled: s.https.driver.enabled, mode: s.https.driver.mode }, webFiltering: s.https.enabled };
      }],
      ['PATCH', '/api/apps/:exe', (b, p) => {
        const exe = String(p.exe).trim().toLowerCase();
        if (!/^[\w .()+-]+\.exe$/i.test(exe)) throw httpError(400, 'expected an executable name like chrome.exe');
        app.settings.update(appPatch(S(), exe, { filter: b.filter, https: b.https }));
        return { exe, ...appState(S(), exe) };
      }],

      ['GET', '/api/extensions', () => ({ items: app.userscripts.list(), settings: S().extensions })],
      ['POST', '/api/extensions', (b) => app.userscripts.install({ url: b.url ? String(b.url).trim() : null, code: b.code ? String(b.code) : null })],
      ['POST', '/api/extensions/update', () => app.userscripts.checkUpdates({ apply: true })],
      ['PATCH', '/api/extensions/:id', (b, p) => { app.userscripts.setEnabled(p.id, b.enabled); return app.userscripts.get(p.id); }],
      ['DELETE', '/api/extensions/:id', (b, p) => { app.userscripts.remove(p.id); return { ok: true }; }],
      ['GET', '/api/extensions/:id/code', (b, p) => ({ code: app.userscripts.code(p.id) })],
      ['PUT', '/api/extensions/:id/code', (b, p) => app.userscripts.updateCode(p.id, String(b.code || ''))],

      ['GET', '/api/https/status', () => app.core.status()],
      ['GET', '/api/https/log', async (b, p, q) => JSON.parse(await app.core.call('GET', `/log?limit=${Math.min(2000, Number(q.get('limit')) || 200)}`))],
      ['POST', '/api/https/clear-exclusions', async () => JSON.parse(await app.core.call('POST', '/clear-exclusions'))],
      ['POST', '/api/https/reload', async () => JSON.parse(await app.core.call('POST', '/reload'))],
      ['GET', '/api/https/ca', () => {
        const file = path.join(app.dataDir, 'ca', 'adhush-ca.pem');
        if (!fs.existsSync(file)) throw httpError(404, 'The certificate is created the first time HTTPS filtering starts.');
        return { path: file, pem: fs.readFileSync(file, 'utf8') };
      }],
    ];
  }

  match(method, pathname) {
    for (const [m, pattern, handler] of this.routes) {
      if (m !== method) continue;
      const pp = pattern.split('/');
      const ap = pathname.split('/');
      if (pp.length !== ap.length) continue;
      const params = {};
      let ok = true;
      for (let i = 0; i < pp.length; i++) {
        if (pp[i].startsWith(':')) params[pp[i].slice(1)] = decodeURIComponent(ap[i]);
        else if (pp[i] !== ap[i]) { ok = false; break; }
      }
      if (ok) return { handler, params };
    }
    return null;
  }

  hostAllowed(req) {
    const host = (req.headers.host || '').toLowerCase();
    return [`127.0.0.1:${this.port}`, `localhost:${this.port}`, `[::1]:${this.port}`].includes(host);
  }

  serveStatic(res, pathname) {
    const rel = pathname === '/' ? 'index.html' : pathname.slice(1);
    const file = path.normalize(path.join(UI_DIR, rel));
    if (!file.startsWith(UI_DIR) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
      res.writeHead(404).end('not found');
      return;
    }
    let body = fs.readFileSync(file);
    if (rel === 'index.html') body = Buffer.from(body.toString('utf8').replace('__API_TOKEN__', this.token));
    res.writeHead(200, {
      'content-type': MIME[path.extname(file)] || 'application/octet-stream',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'content-security-policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
    });
    res.end(body);
  }

  async handle(req, res) {
    const url = new URL(req.url, 'http://localhost');
    if (!this.hostAllowed(req)) {
      res.writeHead(403).end('forbidden host');
      return;
    }
    if (!url.pathname.startsWith('/api/')) {
      if (req.method !== 'GET') { res.writeHead(405).end(); return; }
      this.serveStatic(res, url.pathname);
      return;
    }
    const send = (status, obj) => {
      res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      res.end(JSON.stringify(obj));
    };
    if (req.headers['x-adhush-token'] !== this.token) return send(401, { error: 'missing or invalid API token' });
    const route = this.match(req.method, url.pathname);
    if (!route) return send(404, { error: 'not found' });
    try {
      const body = ['POST', 'PUT', 'PATCH'].includes(req.method) ? await readBody(req) : {};
      const result = await route.handler(body, route.params, url.searchParams);
      if (result?.[RAW]) {
        res.writeHead(200, { 'content-type': result.type, 'content-disposition': `attachment; filename="${result.filename}"`, 'cache-control': 'no-store' });
        return res.end(result.body);
      }
      send(200, result);
    } catch (e) {
      if (!e.status) log.error(`${req.method} ${url.pathname} failed`, e);
      send(e.status || 500, { error: e.message });
    }
  }

  start(portOverride) {
    const { host, port } = this.app.settings.get().api;
    this.port = portOverride || port;
    return new Promise((resolve, reject) => {
      this.server = http.createServer((req, res) => this.handle(req, res));
      this.server.once('error', reject);
      this.server.listen(this.port, host, () => {
        log.info(`UI and API on http://${host}:${this.port}/`);
        resolve();
      });
    });
  }

  stop() {
    return new Promise((resolve) => (this.server ? this.server.close(() => resolve()) : resolve()));
  }
}
