// Supervises the Rust HTTPS filtering proxy (adhush-core): starts it when HTTPS filtering is
// enabled, restarts it with backoff if it exits, and tells it to reload rules on changes.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { logger } from './log.js';

const log = logger('core');
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const RELOAD_DELAY_MS = 2000;
const MEMORY_CHECK_MS = 60 * 1000;
const MEMORY_LIMIT_MB = 1536;

// Windows reports crashes as NTSTATUS exit codes; name the common ones.
const NT_STATUS = {
  0xc0000005: 'access violation',
  0xc0000017: 'out of memory',
  0xc00000fd: 'stack overflow',
  0xc0000409: 'aborted',
  0xc000013a: 'closed by Windows (Ctrl+C or shutdown)',
  0xffffffff: 'ended by another program',
};
export function describeExit(code) {
  if (code == null) return 'no exit code';
  const unsigned = code >>> 0;
  const name = NT_STATUS[unsigned];
  return unsigned > 0xffff ? `code 0x${unsigned.toString(16).toUpperCase()}${name ? `, ${name}` : ''}` : `code ${code}`;
}

export class CoreProcess {
  constructor(app) {
    this.app = app;
    this.child = null;
    this.restarts = 0;
    this.lastError = null;
    this.startedAt = 0;
    this.restartTimer = null;
    this.reloadTimer = null;
    this.running = null;
  }

  // Settings that need a process restart when they change.
  static launchKey(h) {
    return JSON.stringify([h.port, h.controlPort, h.driver.enabled, h.driver.port, h.driver.httpPort]);
  }

  binary() {
    const configured = this.app.settings.get().https.corePath;
    const candidates = [
      configured,
      path.join(ROOT, '..', 'bin', 'adhush-core.exe'), // installed layout: <Program Files>\AdHush\{app,bin}
      path.join(ROOT, 'core', 'target', 'release', 'adhush-core.exe'),
      path.join(ROOT, 'core', 'target', 'release', 'adhush-core'),
      path.join(ROOT, 'core', 'target', 'debug', 'adhush-core.exe'),
      path.join(ROOT, 'core', 'target', 'debug', 'adhush-core'),
    ].filter(Boolean);
    return candidates.find((p) => fs.existsSync(p)) || null;
  }

  // Brings the process in line with settings (start, stop, or restart on port change).
  sync() {
    const h = this.app.settings.get().https;
    if (!h.enabled) return this.stop();
    if (this.child && this.running.key !== CoreProcess.launchKey(h)) this.stop();
    if (!this.child) this.start();
  }

  start() {
    clearTimeout(this.restartTimer);
    const exe = this.binary();
    if (!exe) {
      this.lastError = 'adhush-core binary not found. Build it with: cd core && cargo build --release';
      log.error(this.lastError);
      return;
    }
    const h = this.app.settings.get().https;
    // Our own process is never redirected by driver mode (its DNS upstream traffic must flow directly).
    const args = ['--data', this.app.dataDir, '--port', String(h.port), '--control-port', String(h.controlPort), '--exclude-pid', String(process.pid)];
    log.info(`starting ${exe} ${args.join(' ')}`);
    const child = spawn(exe, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, env: { ...process.env, RUST_LOG: process.env.RUST_LOG || 'info' } });
    this.child = child;
    this.running = { port: h.port, controlPort: h.controlPort, key: CoreProcess.launchKey(h) };
    this.startedAt = Date.now();
    this.lastError = null;
    this.loadedKey = this.inputsKey(); // it loads everything itself on start
    const recent = []; // its last output lines, to explain an unexpected exit
    const emit = (line) => {
      line = line.trim().replace(/^\[[^\]]*\]\s*/, '');
      if (!line) return;
      recent.push(line);
      if (recent.length > 8) recent.shift();
      (/\b(ERROR|crashed|panicked|failed)\b/.test(line) ? log.warn : log.info)(line);
    };
    const pipe = (stream) => {
      let buf = '';
      stream.on('data', (d) => {
        buf += d.toString();
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          emit(buf.slice(0, i));
          buf = buf.slice(i + 1);
        }
      });
      // A dying process often writes its last words without a newline.
      stream.on('end', () => { if (buf) emit(buf); buf = ''; });
    };
    pipe(child.stdout);
    pipe(child.stderr);
    child.on('error', (e) => { this.lastError = e.message; });
    // 'close' waits for its output to be read to the end, unlike 'exit'.
    child.on('close', (code, signal) => {
      if (this.child !== child) return;
      this.child = null;
      clearInterval(this.memoryTimer);
      if (child.intentional) return;
      const reason = recent.filter((l) => /\b(ERROR|crashed|panicked|failed|stopped)\b/i.test(l)).pop();
      this.lastError = `adhush-core exited (${signal || describeExit(code)})${reason ? `: ${reason}` : ''}`;
      log.warn(this.lastError);
      if (recent.length) log.warn(`its last output: ${recent.join(' | ')}`);
      if (!this.app.settings.get().https.enabled) return;
      if (Date.now() - this.startedAt > 60000) this.restarts = 0;
      if (this.restarts === 2) this.app.notifications?.push('error', 'Web filtering keeps stopping', `${this.lastError}. AdHush is restarting it; DNS blocking is not affected.`);
      const delay = Math.min(30000, 1000 * 2 ** this.restarts++);
      this.restartTimer = setTimeout(() => this.sync(), delay);
    });
    clearInterval(this.memoryTimer);
    this.memory = null;
    this.memoryTimer = setInterval(() => this.checkMemory(child), MEMORY_CHECK_MS);
    this.memoryTimer.unref();
  }

  // Safety net: if the web filter ever holds far more memory than it should, restart it (about a
  // second without web filtering; DNS blocking carries on) instead of letting it grow until
  // Windows runs short. Two readings in a row must be over the limit, so a brief peak is fine.
  async checkMemory(child) {
    if (this.child !== child || this.reloading) return;
    let mem;
    try {
      mem = JSON.parse(await this.call('GET', '/status')).memory;
    } catch {
      return;
    }
    if (!mem || this.child !== child) return;
    this.memory = { ...mem, at: Date.now() };
    const limit = this.app.settings.get().https.memoryLimitMb || MEMORY_LIMIT_MB;
    this.overLimit = mem.privateMb > limit ? (this.overLimit || 0) + 1 : 0;
    if (this.overLimit < 2) return;
    this.overLimit = 0;
    this.memoryRestarts = (this.memoryRestarts || 0) + 1;
    log.warn(`adhush-core is using ${mem.privateMb} MB (limit ${limit} MB): restarting it`);
    const today = new Date().toDateString();
    if (this.memoryNoticeDay !== today) {
      this.memoryNoticeDay = today;
      this.app.notifications?.push('warning', 'Web filtering was restarted', `It was using ${(mem.privateMb / 1024).toFixed(1)} GB of memory, so AdHush restarted it. If this keeps happening, try turning off userscripts one at a time.`);
    }
    this.stop();
    this.restartTimer = setTimeout(() => this.sync(), 1000);
  }

  stop() {
    clearTimeout(this.restartTimer);
    clearInterval(this.memoryTimer);
    if (!this.child) return;
    this.child.intentional = true;
    this.child.kill();
    this.child = null;
    log.info('adhush-core stopped');
  }

  async call(method, urlPath) {
    if (!this.child) throw Object.assign(new Error('HTTPS filtering is not running'), { status: 409 });
    const res = await fetch(`http://127.0.0.1:${this.running.controlPort}${urlPath}`, {
      method,
      headers: { 'x-adhush-token': this.app.api.token },
      signal: AbortSignal.timeout(60000),
    });
    const text = await res.text();
    if (!res.ok) throw Object.assign(new Error(`core: ${text}`), { status: 502 });
    return text;
  }

  // Hands the core changed settings straight away (on/off, sites, privacy, blocked elements). Takes
  // milliseconds; rebuilding the rules takes seconds and is only needed for what inputsKey covers.
  async pushConfig() {
    if (!this.child) return;
    // A core that is still starting reads the settings itself.
    await this.call('POST', '/config').catch((e) => log.debug(`settings not handed over: ${e.message}`));
  }

  // A fingerprint of everything the core builds its rules from: the settings that matter for them,
  // the web-filtering lists (by when their text last changed) and the userscripts.
  inputsKey() {
    const s = this.app.settings.get();
    const lists = (this.app.filters?.filters || [])
      .filter((f) => f.scope === 'content' && f.enabled)
      .map((f) => [f.id, f.group, f.changedAt || f.lastUpdate || 0]);
    const settings = [s.extensions, s.api?.port, s.security?.enabled, s.parental?.enabled,
      s.filtering?.userRulesEnabled, s.filtering?.userRules, s.filtering?.allowlist];
    const scripts = this.app.userscripts?.items || [];
    return createHash('sha1').update(JSON.stringify([settings, lists, scripts])).digest('hex');
  }

  // Asks the running core to rebuild its rules, but only when something it reads has changed.
  // Changes arriving close together (a setting saved several times, a batch of list updates) make
  // one rebuild, and a change during a rebuild is picked up by one more rebuild afterwards.
  scheduleReload(delay = RELOAD_DELAY_MS) {
    if (!this.child) return;
    clearTimeout(this.reloadTimer);
    this.reloadTimer = setTimeout(() => this.reloadNow(), delay);
  }

  async reloadNow() {
    if (!this.child) return;
    if (this.reloading) {
      this.reloadAgain = true;
      return;
    }
    const key = this.inputsKey();
    if (key === this.loadedKey) return;
    this.reloading = true;
    try {
      await this.call('POST', '/reload');
      this.loadedKey = key;
      await this.pushConfig(); // settings may have changed while it was rebuilding
    } catch (e) {
      log.warn(`reload failed: ${e.message}`);
    } finally {
      this.reloading = false;
    }
    if (this.reloadAgain) {
      this.reloadAgain = false;
      this.scheduleReload(0);
    }
  }

  async status() {
    const base = {
      enabled: this.app.settings.get().https.enabled, running: !!this.child, pid: this.child?.pid ?? null, binary: this.binary(), lastError: this.lastError,
      memoryLimitMb: this.app.settings.get().https.memoryLimitMb || MEMORY_LIMIT_MB, memoryRestarts: this.memoryRestarts || 0,
    };
    if (!this.child) return base;
    try {
      return { ...base, core: JSON.parse(await this.call('GET', '/status')) };
    } catch (e) {
      return { ...base, core: null, lastError: e.message.includes('fetch failed') ? 'starting…' : e.message };
    }
  }
}
