// "This site isn't working": switches AdHush off for one site in every layer at once.
// Allowlisting alone is not enough (web filtering still decrypts the site), so a broken site is
// added to the DNS/web allowlist *and* to the HTTPS exclusions, and remembered in
// filtering.brokenSites so undoing it removes exactly what was added.
export function siteHost(input) {
  const host = String(input || '').trim().toLowerCase()
    .replace(/^[a-z]+:\/\//, '').replace(/[/?#:].*$/, '').replace(/\.$/, '').replace(/^www\./, '');
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host)) throw Object.assign(new Error('enter a site like example.com'), { status: 400 });
  return host;
}

// Returns the settings patch that marks (broken = true) or unmarks a site.
export function brokenSitePatch(s, host, broken) {
  const allow = s.filtering.allowlist.domains.map((d) => (typeof d === 'string' ? { name: d, enabled: true } : d));
  const excl = s.https.exclusions.map((d) => d.name ?? d);
  const list = s.filtering.brokenSites || [];
  if (broken) {
    return {
      filtering: {
        brokenSites: [...new Set([...list, host])],
        allowlist: { enabled: true, domains: allow.some((d) => d.name === host) ? allow : [...allow, { name: host, enabled: true }] },
      },
      https: { exclusions: excl.includes(host) ? excl : [...excl, host] },
    };
  }
  return {
    filtering: { brokenSites: list.filter((h) => h !== host), allowlist: { domains: allow.filter((d) => d.name !== host) } },
    https: { exclusions: excl.filter((d) => d !== host) },
  };
}

// Sites that were switched off, but whose allowlist entry is gone: AdHush was turned back on there from
// the extension or the lists page, so the HTTPS exclusion has to go too, or web filtering stays off.
export function sitesTurnedBackOn(s) {
  const off = new Set(s.filtering.allowlist.domains.filter((d) => typeof d === 'string' || d.enabled !== false).map((d) => d.name ?? d));
  return (s.filtering.brokenSites || []).filter((h) => !off.has(h));
}

const covers = (host, d) => host === d || host.endsWith('.' + d);

// Settings patch that hides AdHush from one site ("This site detected AdHush"), or stops doing so.
export function hideSitePatch(s, host, hide) {
  const others = s.https.hideSites.filter((d) => (hide ? d !== host : !covers(host, d)));
  return { https: { hideSites: hide ? [...others, host] : others } };
}

// User rules without `site##selector`: undoes one blocked element. A rule written for several sites
// keeps the others.
export function removeHide(text, site, selector) {
  return text.split(/\r?\n/).flatMap((line) => {
    const at = line.indexOf('##');
    if (at < 1 || line.trim().startsWith('!') || line.slice(at + 2).trim() !== selector) return [line];
    const sites = line.slice(0, at).split(',').map((d) => d.trim());
    const kept = sites.filter((d) => d.toLowerCase().replace(/^www\./, '') !== site);
    if (kept.length === sites.length) return [line];
    return kept.length ? [`${kept.join(',')}##${selector}`] : [];
  }).join('\n');
}

// What was blocked on one site and why. `items`: the web filter's log for it (newest first);
// `dns`: addresses the browser extension saw its pages contact.
export function siteReport({ host, items, dns, listOf, check }) {
  const groups = new Map();
  for (const e of items.filter((x) => x.action === 'blocked' || x.action === 'redirected')) {
    const key = `${e.rule}\n${e.host}`;
    const g = groups.get(key) || { host: e.host, rule: e.rule, list: listOf(e.rule), types: [], count: 0, example: e.url, last: e.time };
    g.count++;
    if (!g.types.includes(e.type)) g.types.push(e.type);
    groups.set(key, g);
  }
  const blockedDns = dns.map((name) => check(name)).filter((r) => r.action === 'block').map((r) => ({ host: r.name, rule: r.rule, list: r.filterName }));
  return {
    host,
    requests: items.length,
    web: [...groups.values()].sort((a, b) => b.count - a.count),
    dns: blockedDns.sort((a, b) => a.host.localeCompare(b.host)),
  };
}
