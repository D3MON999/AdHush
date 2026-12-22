// Native messaging host (com.adhush.host) for the AdHush Assistant browser extension.
// Chrome/Edge start it per request and talk over stdio: a 4-byte little-endian length
// followed by UTF-8 JSON. It only accepts a fixed set of commands and calls the local API
// with the per-install token, so the extension never sees the token.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));

export function dataDir() {
  if (process.env.ADHUSH_DATA) return process.env.ADHUSH_DATA;
  const candidates = [
    path.join(process.env.ProgramData || 'C:\\ProgramData', 'AdHush'),
    path.join(HERE, '..', 'data'), // development checkout
  ];
  return candidates.find((d) => fs.existsSync(path.join(d, 'api-token'))) || candidates[0];
}

function apiBase(dir) {
  try {
    const s = JSON.parse(fs.readFileSync(path.join(dir, 'settings.json'), 'utf8'));
    if (s.api?.port) return `http://127.0.0.1:${s.api.port}`;
  } catch {}
  return 'http://127.0.0.1:8899';
}

export function normalizeHost(h) {
  return String(h || '').trim().toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
}

export function isAllowlisted(domains, host) {
  return domains.some((d) => d.enabled !== false && (host === d.name || host.endsWith('.' + d.name)));
}

// host##<css selector>; `##+js(...)` scriptlets and `##^` HTML filters are refused.
const SELECTOR_RULE = /^[a-z0-9.-]+##(?![+^])[^\n\r]{1,500}$/i;

// The user's own `site##selector` rules, for the extension to apply where the web filter can't.
export function siteHides(text) {
  const hides = {};
  const parse = (line, marker) => {
    const at = line.indexOf(marker);
    const selector = at > 0 ? line.slice(at + marker.length).trim() : '';
    if (!selector || /^[+^]/.test(selector) || /[{}<]/.test(selector) || /[~*/\s#]/.test(line.slice(0, at))) return [];
    return line.slice(0, at).split(',').map((d) => [normalizeHost(d), selector]).filter(([d]) => d);
  };
  const lines = String(text || '').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('!'));
  const cancelled = new Set(lines.flatMap((l) => parse(l, '#@#')).map((h) => h.join('##')));
  for (const [host, selector] of lines.filter((l) => !l.includes('#@#')).flatMap((l) => parse(l, '##'))) {
    if (!cancelled.has(`${host}##${selector}`) && !hides[host]?.includes(selector)) (hides[host] ||= []).push(selector);
  }
  return hides;
}

export async function handle(msg, call) {
  switch (msg?.cmd) {
    case 'site': {
      const [status, list, hide, rules] = await Promise.all([call('GET', '/api/status'), call('GET', '/api/lists/allowlist'), call('GET', '/api/sites/hide'), call('GET', '/api/rules')]);
      const host = normalizeHost(msg.host);
      const covers = (d) => !!host && (host === d || host.endsWith('.' + d));
      return {
        ok: true, protection: status.protection, allowlisted: !!host && list.enabled && isAllowlisted(list.domains, host),
        hiding: { ready: hide.ready, everywhere: hide.all, here: hide.sites.some(covers) },
        elements: rules.enabled ? Object.entries(siteHides(rules.text)).filter(([d]) => covers(d)).flatMap(([site, list2]) => list2.map((selector) => ({ site, selector }))) : [],
      };
    }
    case 'allow': {
      const host = normalizeHost(msg.host);
      if (!/^[a-z0-9.-]+\.[a-z0-9-]+$/.test(host)) throw new Error('invalid host');
      const list = await call('GET', '/api/lists/allowlist');
      // Re-enabling filtering removes the exact entry and any parent entry that covers the host.
      const domains = msg.allowed
        ? [...list.domains.filter((d) => d.name !== host), { name: host, enabled: true }]
        : list.domains.filter((d) => !(host === d.name || host.endsWith('.' + d.name)));
      await call('PUT', '/api/lists/allowlist', { domains, ...(msg.allowed ? { enabled: true } : {}) });
      return { ok: true };
    }
    case 'pause': {
      const minutes = Math.min(1440, Math.max(1, Number(msg.minutes) || 30));
      return { ok: true, protection: await call('POST', '/api/protection/pause', { minutes }) };
    }
    case 'resume':
      return { ok: true, protection: await call('POST', '/api/protection', { enabled: true }) };
    case 'rule': {
      const rule = String(msg.rule || '').trim();
      if (!SELECTOR_RULE.test(rule)) throw new Error('only cosmetic rules (host##selector) can be added from the browser');
      await call('POST', '/api/rules/add', { rule });
      return { ok: true };
    }
    case 'hides': {
      // Nothing to hide while protection is off, or on sites where AdHush is switched off.
      const [status, rules, list] = await Promise.all([call('GET', '/api/status'), call('GET', '/api/rules'), call('GET', '/api/lists/allowlist')]);
      const hides = status.protection.active && rules.enabled ? siteHides(rules.text) : {};
      return { ok: true, hides, off: list.enabled ? list.domains.filter((d) => d.enabled !== false).map((d) => d.name) : [] };
    }
    case 'unhide': {
      // Undo one blocked element.
      await call('POST', '/api/rules/remove-hide', { host: normalizeHost(msg.host), selector: String(msg.selector || '') });
      return { ok: true };
    }
    case 'detected': {
      // "This site detected AdHush": hide from just this site.
      await call('POST', '/api/sites/hide', { host: normalizeHost(msg.host), hide: msg.hide !== false });
      return { ok: true };
    }
    case 'report': {
      const host = normalizeHost(msg.host);
      if (!/^[a-z0-9.-]+\.[a-z0-9-]+$/.test(host)) throw new Error('invalid host');
      if (Array.isArray(msg.hosts)) await call('POST', '/api/sites/seen', { host, hosts: msg.hosts });
      return { ok: true, url: `${call.base}/#/report?site=${encodeURIComponent(host)}` };
    }
    case 'broken': {
      // "This site isn't working": allowlist + never decrypt, in one step (see src/sites.js).
      const host = normalizeHost(msg.host);
      if (!/^[a-z0-9.-]+\.[a-z0-9-]+$/.test(host)) throw new Error('invalid host');
      await call('POST', '/api/sites/broken', { host, broken: msg.broken !== false });
      return { ok: true };
    }
    case 'blocked': {
      // Which of the sites a page contacted does AdHush block? The extension sends host names only.
      const hosts = [...new Set((Array.isArray(msg.hosts) ? msg.hosts : []).map((h) => String(h).trim().toLowerCase()))]
        .filter((h) => h.length <= 253 && /^[a-z0-9.-]+\.[a-z0-9-]+$/.test(h)).slice(0, 150);
      const results = await Promise.all(hosts.map((h) => call('GET', `/api/check?name=${encodeURIComponent(h)}`).catch((e) => e)));
      // If AdHush couldn't answer at all, say so instead of claiming nothing was blocked.
      const firstError = results.find((r) => r instanceof Error);
      if (firstError && results.every((r) => r instanceof Error)) throw firstError;
      return { ok: true, blocked: results.filter((r) => r && r.action === 'block').map((r) => ({ host: r.name, filter: r.filterName, rule: r.rule })) };
    }
    case 'ui':
      return { ok: true, url: `${call.base}/` };
    default:
      throw new Error('unknown command');
  }
}

function makeCaller() {
  const dir = dataDir();
  const base = apiBase(dir);
  let token;
  try {
    token = fs.readFileSync(path.join(dir, 'api-token'), 'utf8').trim();
  } catch {
    throw new Error('AdHush is not installed (no API token found)');
  }
  const call = async (method, p, body) => {
    let res;
    try {
      res = await fetch(base + p, {
        method,
        headers: { 'x-adhush-token': token, ...(body ? { 'content-type': 'application/json' } : {}) },
        body: body ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(5000),
      });
    } catch {
      throw new Error('AdHush is not running');
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  };
  call.base = base;
  return call;
}

function write(obj) {
  const json = Buffer.from(JSON.stringify(obj), 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32LE(json.length, 0);
  process.stdout.write(Buffer.concat([len, json]));
}

function main() {
  let buf = Buffer.alloc(0);
  let pending = 0;
  let ended = false;
  const maybeExit = () => { if (ended && pending === 0) process.exit(0); };
  process.stdin.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 4) {
      const n = buf.readUInt32LE(0);
      if (n > 1024 * 1024) process.exit(1);
      if (buf.length < 4 + n) break;
      const raw = buf.subarray(4, 4 + n).toString('utf8');
      buf = buf.subarray(4 + n);
      pending++;
      (async () => {
        try {
          write(await handle(JSON.parse(raw), makeCaller()));
        } catch (e) {
          write({ ok: false, error: e.message });
        } finally {
          pending--;
          maybeExit();
        }
      })();
    }
  });
  process.stdin.on('end', () => { ended = true; maybeExit(); });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
