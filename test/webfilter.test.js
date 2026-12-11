import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { App } from '../src/app.js';
import { describeExit } from '../src/core.js';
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
