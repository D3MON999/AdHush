import test from 'node:test';
import assert from 'node:assert/strict';
import { brokenSitePatch, hideSitePatch, removeHide, siteHost, siteReport } from '../src/sites.js';
import { DEFAULTS, deepMerge } from '../src/settings.js';

test('site host parsing', () => {
  assert.equal(siteHost('https://www.Gemini.google.com/app?x=1'), 'gemini.google.com');
  assert.equal(siteHost('example.com.'), 'example.com');
  assert.equal(siteHost('shop.example.co.uk:8443/cart'), 'shop.example.co.uk');
  assert.throws(() => siteHost('not a site'), /example\.com/);
  assert.throws(() => siteHost(''), /example\.com/);
});

test('broken site: allowlist + HTTPS exclusion, undone exactly', () => {
  let s = structuredClone(DEFAULTS);
  s.filtering.allowlist.domains = [{ name: 'mine.org', enabled: true }];
  s.https.exclusions = ['bank.example'];
  s = deepMerge(s, brokenSitePatch(s, 'gemini.google.com', true));
  assert.deepEqual(s.filtering.allowlist.domains.map((d) => d.name), ['mine.org', 'gemini.google.com']);
  assert.deepEqual(s.https.exclusions, ['bank.example', 'gemini.google.com']);
  assert.deepEqual(s.filtering.brokenSites, ['gemini.google.com']);
  // marking twice changes nothing
  const again = deepMerge(s, brokenSitePatch(s, 'gemini.google.com', true));
  assert.deepEqual(again, s);
  s = deepMerge(s, brokenSitePatch(s, 'gemini.google.com', false));
  assert.deepEqual(s.filtering.allowlist.domains.map((d) => d.name), ['mine.org']);
  assert.deepEqual(s.https.exclusions, ['bank.example']);
  assert.deepEqual(s.filtering.brokenSites, []);
});

test('hiding on one site, and undoing it', () => {
  const s = { https: { hideSites: ['a.com'] } };
  assert.deepEqual(hideSitePatch(s, 'b.com', true).https.hideSites, ['a.com', 'b.com']);
  assert.deepEqual(hideSitePatch(s, 'a.com', true).https.hideSites, ['a.com'], 'no duplicates');
  assert.deepEqual(hideSitePatch(s, 'www.a.com', false).https.hideSites, [], 'undo from a subdomain');
});

test('undoing a blocked element removes exactly that rule', () => {
  const text = '! my rules\na.com##.x\na.com,b.com##.y\n||ads.com^\nc.com##.x';
  assert.equal(removeHide(text, 'a.com', '.x'), '! my rules\na.com,b.com##.y\n||ads.com^\nc.com##.x');
  assert.equal(removeHide(text, 'a.com', '.y'), '! my rules\na.com##.x\nb.com##.y\n||ads.com^\nc.com##.x', 'the other site keeps it');
  assert.equal(removeHide(text, 'd.com', '.x'), text);
});

test('site report groups blocks by rule and names the list', () => {
  const e = (action, host, rule, type = 'script') => ({ action, host, rule, type, url: `https://${host}/a`, time: 1 });
  const r = siteReport({
    host: 'site.org', dns: ['t.net', 'ok.net'],
    items: [e('blocked', 'ads.com', '||ads.com^'), e('redirected', 'ads.com', '||ads.com^', 'image'), e('allowed', 'site.org', null), e('blocked', 'x.com', '/x/')],
    listOf: (rule) => (rule === '||ads.com^' ? 'EasyList' : null),
    check: (name) => (name === 't.net' ? { name, action: 'block', rule: '||t.net^', filterName: 'DNS list' } : { name, action: 'none' }),
  });
  assert.equal(r.requests, 4);
  assert.deepEqual([r.web[0].host, r.web[0].count, r.web[0].list, r.web[0].types], ['ads.com', 2, 'EasyList', ['script', 'image']]);
  assert.equal(r.web.length, 2);
  assert.deepEqual(r.dns, [{ host: 't.net', rule: '||t.net^', list: 'DNS list' }]);
});
