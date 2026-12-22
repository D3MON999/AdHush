// Relays requests from the popup and the element picker to the AdHush native host.
// The host (com.adhush.host) only accepts a fixed set of commands; see host/host.mjs.
const HOST = 'com.adhush.host';

function native(msg) {
  return new Promise((resolve) => {
    chrome.runtime.sendNativeMessage(HOST, msg, (res) => {
      if (chrome.runtime.lastError) resolve({ ok: false, error: 'AdHush is not installed or not running (' + chrome.runtime.lastError.message + ')' });
      else resolve(res || { ok: false, error: 'no response' });
    });
  });
}

// Elements the user blocked. The web filter hides them in the page itself; the extension does it too,
// because some pages never pass through the web filter (sites it leaves alone, pages an app-like site
// keeps in the browser). The rules live in AdHush: this is a copy, refreshed as pages open.
const ALL_SITES = { origins: ['<all_urls>'] };
const SYNC_EVERY_MS = 5 * 60 * 1000;
let rules = { hides: {}, off: [], at: 0 };
const rulesLoaded = chrome.storage.local.get('rules').then((v) => { if (v.rules) rules = v.rules; }, () => {});
let syncing = null;

function selectorsFor(host) {
  const covers = (d) => host === d || host.endsWith('.' + d);
  if (rules.off.some(covers)) return [];
  return Object.entries(rules.hides).filter(([d]) => covers(d)).flatMap(([, list]) => list);
}

function syncRules() {
  syncing ||= native({ cmd: 'hides' }).then((r) => {
    if (r.ok) rules = { hides: r.hides, off: r.off, at: Date.now() };
    // An AdHush that is off or older can't answer: keep the copy, and don't ask again for a while.
    else rules.at = Date.now();
    chrome.storage.local.set({ rules }).catch(() => {});
  }).finally(() => { syncing = null; });
  return syncing;
}

// Firefox names a page by its frame only.
function pageTarget(sender) {
  return sender.documentId ? { tabId: sender.tab.id, documentIds: [sender.documentId] } : { tabId: sender.tab.id, frameIds: [sender.frameId || 0] };
}

// 'USER' styles outrank everything a page can do, last as long as the page does, and leave nothing
// in it for the site to find. One call per selector, so a broken one can't void the others.
function style(method, target, selectors) {
  return Promise.all(selectors.map((s) => chrome.scripting[method]({ target, origin: 'USER', css: `${s}{display:none!important}` }).catch(() => {})));
}

// Runs for every page and frame as it opens (page.js).
async function pageOpened(sender) {
  await rulesLoaded;
  const host = hostOf(sender.url || '');
  if (!host || !sender.tab) return;
  const target = pageTarget(sender);
  const before = selectorsFor(host);
  await style('insertCSS', target, before);
  // A site with blocked elements is checked every time, so undoing one shows on the next visit.
  if (!before.length && Date.now() - rules.at < SYNC_EVERY_MS) return;
  await syncRules();
  const now = selectorsFor(host);
  await style('removeCSS', target, before.filter((s) => !now.includes(s)));
  await style('insertCSS', target, now.filter((s) => !before.includes(s)));
}

async function watchPages() {
  if (!(await chrome.permissions.contains(ALL_SITES))) return;
  const script = { id: 'page', js: ['page.js'], matches: ['http://*/*', 'https://*/*'], runAt: 'document_start', allFrames: true };
  const known = await chrome.scripting.getRegisteredContentScripts({ ids: ['page'] });
  if (!known.length) await chrome.scripting.registerContentScripts([script]).catch(() => {});
}
watchPages();

// Saves a picked element and hides it right away in this page.
async function blockElement({ host, selector }, sender) {
  const r = await native({ cmd: 'rule', rule: `${host}##${selector}` });
  if (!r.ok) return r;
  await rulesLoaded;
  rules.hides[host] = [...new Set([...(rules.hides[host] || []), selector])];
  chrome.storage.local.set({ rules }).catch(() => {});
  await style('insertCSS', pageTarget(sender), [selector]);
  return r;
}

// The permission prompt can close the popup before it starts the picker: finish the job here.
chrome.permissions.onAdded.addListener(async () => {
  await watchPages();
  const { pickIn } = await chrome.storage.session.get('pickIn');
  await chrome.storage.session.remove('pickIn');
  if (pickIn !== undefined) startPicker(pickIn).catch(() => {});
});

async function startPicker(tabId) {
  await chrome.scripting.executeScript({ target: { tabId }, files: ['picker.js'] });
}

// "What was blocked on this page": only after the user allows it from the popup (an optional
// permission), the extension notes which sites each tab contacts. The list stays in this browser's
// session storage, is cleared when the tab loads a new page or closes, and only host names are kept.
const MAX_HOSTS = 300;
let tabs = {};
const loaded = chrome.storage.session.get('tabs').then((v) => { tabs = v.tabs || {}; }, () => {});
let saveTimer = null;

function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => chrome.storage.session.set({ tabs }).catch(() => {}), 400);
}

function hostOf(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.hostname.toLowerCase() : '';
  } catch {
    return '';
  }
}

function note(details, failed) {
  if (details.tabId < 0) return;
  const host = hostOf(details.url);
  if (!host) return;
  loaded.then(() => {
    const key = String(details.tabId);
    if (details.type === 'main_frame' && !failed) tabs[key] = { page: host, hosts: {} };
    const tab = tabs[key] || (tabs[key] = { page: '', hosts: {} });
    let h = tab.hosts[host];
    if (!h) {
      if (Object.keys(tab.hosts).length >= MAX_HOSTS) return;
      h = tab.hosts[host] = { count: 0, failed: 0 };
    }
    if (failed) h.failed++;
    else h.count++;
    save();
  });
}

chrome.webRequest.onBeforeRequest.addListener((d) => note(d, false), { urls: ['<all_urls>'] });
chrome.webRequest.onErrorOccurred.addListener((d) => note(d, true), { urls: ['<all_urls>'] });
chrome.tabs.onRemoved.addListener((tabId) => loaded.then(() => { delete tabs[String(tabId)]; save(); }));

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg?.type === 'native') {
    // Protection or a site was switched: the copy of the rules may be out of date.
    if (['pause', 'resume', 'broken', 'allow', 'unhide'].includes(msg.body?.cmd)) rules.at = 0;
    native(msg.body).then(async (r) => {
      if (msg.body?.cmd === 'unhide' && r.ok) await syncRules(); // before the page reloads
      reply(r);
    });
  }
  else if (msg?.type === 'page') { pageOpened(sender).catch(() => {}); return false; }
  else if (msg?.type === 'block') blockElement(msg, sender).then(reply, (e) => reply({ ok: false, error: e.message }));
  else if (msg?.type === 'pick') startPicker(msg.tabId).then(() => reply({ ok: true }), (e) => reply({ ok: false, error: e.message }));
  else if (msg?.type === 'seen') loaded.then(() => reply(tabs[String(msg.tabId)] || null));
  else return false;
  return true; // async reply
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: 'adhush-pick', title: 'Block element…', contexts: ['page', 'image', 'link', 'frame'] });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === 'adhush-pick' && tab?.id !== undefined) startPicker(tab.id).catch(() => {});
});
