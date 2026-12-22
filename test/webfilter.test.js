import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { App } from '../src/app.js';
import { describeExit } from '../src/core.js';
import { FIREFOX_ID, firefoxManifest } from '../scripts/firefox-extension.mjs';
import { brokenSitePatch } from '../src/sites.js';
import { CHECKED_HOSTS } from '../src/hide.js';
import { siteHides, handle } from '../host/host.mjs';
import { UserscriptManager } from '../src/userscripts.js';

function makeApp(t) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adhush-webfilter-'));
  t.after(() => fs.rmSync(dataDir, { recursive: true, force: true }));
  const app = new App({ dataDir, version: 'test' });
  app.windowsPrivacy.sync = () => {}; // never touch this PC's registry from a test
  return app;
}

// A stand-in for a running adhush-core: counts reloads and answers status with a memory figure.
function fakeCore(app, { privateMb = 50 } = {}) {
  const calls = [];
  app.core.child = { pid: 1 };
  app.core.running = { controlPort: 0, key: '' };
  app.core.loadedKey = app.core.inputsKey();
  app.core.call = async (method, url) => {
    calls.push(`${method} ${url}`);
    if (url === '/status') return JSON.stringify({ memory: { privateMb, workingSetMb: privateMb } });
    return '{}';
  };
  return calls;
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

test('crash exit codes are named', () => {
  assert.equal(describeExit(1), 'code 1');
  assert.equal(describeExit(-1073740791), 'code 0xC0000409, aborted');
  assert.equal(describeExit(3221225477), 'code 0xC0000005, access violation');
  assert.equal(describeExit(null), 'no exit code');
});

test('web filter reloads only when something it reads changed', async (t) => {
  const app = makeApp(t);
  const calls = fakeCore(app);
  const reloads = () => calls.filter((c) => c === 'POST /reload').length;

  await app.core.reloadNow();
  assert.equal(reloads(), 0, 'nothing changed since it started');

  // A DNS-only list changing must not rebuild the web filter.
  const dnsList = app.filters.filters.find((f) => f.enabled && (f.scope || 'dns') === 'dns');
  dnsList.changedAt = Date.now();
  await app.core.reloadNow();
  assert.equal(reloads(), 0, 'DNS list changes are not the web filter\'s business');

  // A web list really changing does.
  const webList = app.filters.filters.find((f) => f.scope === 'content');
  webList.enabled = true;
  webList.changedAt = Date.now();
  await app.core.reloadNow();
  assert.equal(reloads(), 1);
  await app.core.reloadNow();
  assert.equal(reloads(), 1, 'and only once');

  // Checking a list that turned out unchanged (lastCheck moves, changedAt doesn't) is ignored.
  webList.lastCheck = Date.now() + 1000;
  await app.core.reloadNow();
  assert.equal(reloads(), 1);
});

test('several quick changes make one reload, and a change during a reload one more', async (t) => {
  const app = makeApp(t);
  const calls = fakeCore(app);
  let release;
  const original = app.core.call;
  app.core.call = async (method, url) => {
    if (url === '/reload') await new Promise((r) => (release = r));
    return original(method, url);
  };
  const reloads = () => calls.filter((c) => c === 'POST /reload').length;

  for (const rules of ['a', 'b', 'c']) {
    app.settings.update({ filtering: { userRules: `||${rules}.example^` } });
    app.core.scheduleReload(20);
  }
  await wait(60);
  assert.ok(release, 'one reload started');
  app.settings.update({ filtering: { userRules: '||d.example^' } });
  app.core.scheduleReload(0);
  await wait(20);
  release();
  await wait(60);
  assert.ok(release);
  release();
  await wait(20);
  assert.equal(reloads(), 2, 'three quick changes → one reload, a change during it → one more');
  clearTimeout(app.core.reloadTimer);
});

test('DNS engine is not rebuilt for changes that do not affect it', async (t) => {
  const app = makeApp(t);
  app.rebuildEngine();
  const first = app.engine;
  const webList = app.filters.filters.find((f) => f.scope === 'content');
  webList.changedAt = Date.now();
  app.scheduleRebuild();
  await wait(400);
  assert.equal(app.engine, first, 'a web list changing leaves the DNS engine alone');
  app.settings.update({ filtering: { userRules: '||x.example^', userRulesEnabled: true } });
  app.scheduleRebuild(); // what the settings listener does once the app is started
  await wait(400);
  assert.notEqual(app.engine, first, 'a DNS rule change rebuilds it');
});

test('memory safety net restarts the web filter after two readings over the limit', async (t) => {
  const app = makeApp(t);
  app.settings.update({ https: { enabled: true } });
  fakeCore(app, { privateMb: 3000 });
  const child = app.core.child;
  let stopped = 0;
  app.core.stop = () => { stopped++; app.core.child = null; };
  app.core.sync = () => {};
  await app.core.checkMemory(child);
  assert.equal(stopped, 0, 'one reading is not enough');
  assert.equal(app.core.memory.privateMb, 3000);
  await app.core.checkMemory(child);
  assert.equal(stopped, 1);
  assert.equal(app.core.memoryRestarts, 1);
  assert.equal(app.notifications.since(0).items.filter((n) => n.title === 'Web filtering was restarted').length, 1);
  clearTimeout(app.core.restartTimer);
});

test('memory under the limit is left alone', async (t) => {
  const app = makeApp(t);
  fakeCore(app, { privateMb: 400 });
  const child = app.core.child;
  let stopped = 0;
  app.core.stop = () => { stopped++; };
  for (let i = 0; i < 3; i++) await app.core.checkMemory(child);
  assert.equal(stopped, 0);
});

test('userscript list reports how many sites a script runs on, without sending them all', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'adhush-us-list-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const matches = Array.from({ length: 20000 }, (_, i) => `*://*.site${i}.com/*`);
  const code = `// ==UserScript==\n// @name Big\n// @namespace t\n// @version 1\n${matches.map((m) => `// @match ${m}`).join('\n')}\n// ==/UserScript==\nvoid 0;`;
  const mgr = new UserscriptManager(dir).load();
  await mgr.install({ code });
  const [item] = mgr.list();
  assert.equal(item.siteCount, 20000);
  assert.equal(item.matches.length, 4);
  assert.ok(JSON.stringify(item).length < 2000);
});

test('a new log file starts with a UTF-8 byte order mark', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'adhush-log-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { configureLogger, logger } = await import('../src/log.js');
  configureLogger({ dir });
  logger('test').info('uBlock filters – Annoyances');
  await wait(50);
  const bytes = fs.readFileSync(path.join(dir, 'adhush.log'));
  assert.deepEqual([...bytes.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
  assert.ok(bytes.toString('utf8').includes('uBlock filters – Annoyances'));
  configureLogger({});
});

test('on/off, blocked elements and sites reach the web filter without a rebuild', async (t) => {
  const app = makeApp(t);
  const calls = fakeCore(app);
  app.settings.on('change', (sections) => app.onSettingsChange(sections));
  app.settings.update({ protection: { enabled: false } });
  await wait(5);
  assert.deepEqual(calls, ['POST /config']);
  await app.core.reloadNow();
  assert.deepEqual(calls, ['POST /config'], 'switching protection does not rebuild the rules');
  app.settings.update({ filtering: { userRules: 'site.org##.promo' } });
  await wait(5);
  assert.equal(calls.length, 2, 'a blocked element is handed over at once');
  await app.core.reloadNow();
  assert.deepEqual(calls.slice(2), ['POST /reload', 'POST /config']);
  clearTimeout(app.core.reloadTimer);
  clearTimeout(app.rebuildTimer);
});

test('hiding from websites leaves ad-check addresses to the web filter, but never beats the user', (t) => {
  const app = makeApp(t);
  const host = CHECKED_HOSTS[0];
  app.buildSources = ((original) => () => [{ filterId: 1, text: `||${host}^\n||doubleclick.net^` }, ...original.call(app)])(app.buildSources);
  const action = (name) => { app.rebuildEngine(); return app.engine.match(name).action; };
  const web = app.filters.filters.find((f) => f.id === 100);
  web.enabled = true;
  assert.equal(action(host), 'block');
  app.settings.update({ https: { hideFromSites: true } });
  assert.equal(action(host), 'block', 'web filtering is off: DNS keeps blocking');
  app.settings.update({ https: { enabled: true } });
  assert.equal(action(host), 'allow');
  assert.equal(action('evil.doubleclick.net'), 'block', 'only the listed addresses');
  app.settings.update({ filtering: { blocklist: { domains: [{ name: host, enabled: true }] } } });
  assert.equal(action(host), 'block', 'the user\'s blocklist wins');
  app.settings.update({ filtering: { blocklist: { domains: [] } } });
  for (const f of app.filters.filters) if (f.scope === 'content') f.enabled = false;
  assert.equal(action(host), 'block', 'no web ad list to take over');
});

test('extension gets the user\'s blocked elements, and none while protection is off', async () => {
  const text = '! note\nsite.org##.promo > div\nwww.a.com,b.com##[id="x"]\n##.generic\n||ads.com^\nsite.org##+js(set, a, 1)\nsite.org##.gone\nsite.org#@#.gone';
  assert.deepEqual(siteHides(text), { 'site.org': ['.promo > div'], 'a.com': ['[id="x"]'], 'b.com': ['[id="x"]'] });
  let active = true;
  const call = async (_m, p) => ({ '/api/status': { protection: { active } }, '/api/rules': { enabled: true, text }, '/api/lists/allowlist': { enabled: true, domains: [{ name: 'off.org', enabled: true }] } })[p];
  const on = await handle({ cmd: 'hides' }, call);
  assert.equal(Object.keys(on.hides).length, 3);
  assert.deepEqual(on.off, ['off.org']);
  active = false;
  assert.deepEqual((await handle({ cmd: 'hides' }, call)).hides, {});
});

test('reporting a site checks the lists at once, but not again and again', async (t) => {
  const app = makeApp(t);
  const asked = [];
  app.filters.updateAll = async (o) => { asked.push(o); return [{ name: 'EasyList', status: 'updated' }]; };
  await app.refreshListsFor('site.org');
  await app.refreshListsFor('other.org');
  assert.deepEqual(asked, [{ now: true }]);
  assert.ok(app.notifications.since(0).items.some((n) => n.title === 'Newer filter lists installed'));
});

test('Firefox extension: right manifest, and setup lets the same ID in', () => {
  const chrome = JSON.parse(fs.readFileSync(new URL('../extension/manifest.json', import.meta.url), 'utf8'));
  const ff = firefoxManifest(chrome);
  assert.equal(ff.version, chrome.version);
  assert.ok(!ff.key && !ff.background.service_worker);
  assert.deepEqual(ff.background.scripts, ['background.js']);
  assert.equal(ff.browser_specific_settings.gecko.id, FIREFOX_ID);
  const setup = fs.readFileSync(new URL('../installer/post-install.ps1', import.meta.url), 'utf8');
  assert.ok(setup.includes(`allowed_extensions = @('${FIREFOX_ID}')`));
});

test('turning a site back on also filters its pages again', (t) => {
  const app = makeApp(t);
  app.settings.on('change', (sections) => { if (sections.includes('filtering')) app.filterSitesAgain(); });
  const mine = app.settings.get().https.exclusions.length;
  app.settings.update(brokenSitePatch(app.settings.get(), 'site.org', true));
  app.settings.update(brokenSitePatch(app.settings.get(), 'other.org', true));
  assert.ok(app.settings.get().https.exclusions.includes('site.org'));
  // what the extension's switch does
  app.settings.update({ filtering: { allowlist: { domains: app.settings.get().filtering.allowlist.domains.filter((d) => d.name !== 'site.org') } } });
  const s = app.settings.get();
  assert.ok(!s.https.exclusions.includes('site.org') && !s.filtering.brokenSites.includes('site.org'));
  assert.ok(s.https.exclusions.includes('other.org'), 'a site still switched off stays off');
  assert.equal(s.https.exclusions.length, mine + 1);
});
