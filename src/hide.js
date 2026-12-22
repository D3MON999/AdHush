// "Hide AdHush from websites" (https.hideFromSites). Ad-block checks load a well-known ad script and
// see if it fails. Blocked at DNS it always fails, before the web filter can answer with a harmless
// stand-in. So while hiding, these few addresses pass DNS and the web filter deals with them instead.
// DNS can't tell which site is asking, so hiding on one site moves them for every site; the web filter
// still blocks them everywhere. Only addresses the web lists have stand-ins for belong here.
export const CHECKED_HOSTS = [
  'pagead2.googlesyndication.com', 'tpc.googlesyndication.com', 'www.googletagservices.com',
  'securepubads.g.doubleclick.net', 'pubads.g.doubleclick.net', 'googleads.g.doubleclick.net',
  'static.doubleclick.net', 'ad.doubleclick.net', 'adservice.google.com', 'www.googleadservices.com',
  'www.google-analytics.com', 'ssl.google-analytics.com',
  'c.amazon-adsystem.com', 'static.ads-twitter.com', 'sb.scorecardresearch.com',
];
// EasyList, uBlock filters and AdGuard Base: without one of them the web filter would let the ads in.
const WEB_AD_LISTS = [100, 102, 103];

export function hidingFromSites(settings, activeContentIds) {
  const { enabled, hideFromSites, hideSites } = settings.https;
  return enabled && (hideFromSites || hideSites.length > 0) && WEB_AD_LISTS.some((id) => activeContentIds.includes(id));
}

// Plain exceptions: the user's own blocklist and $important rules still win.
export function checkedHostRules() {
  return CHECKED_HOSTS.map((h) => `@@|${h}^`).join('\n');
}
