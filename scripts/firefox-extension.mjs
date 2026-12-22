// Makes the Firefox version of the browser extension: the same files with a Firefox manifest.
//   node scripts/firefox-extension.mjs <output folder>
// Release versions of Firefox only keep an extension that Mozilla has signed (addons.mozilla.org,
// free, needs the author's account). Unsigned, it can be loaded for testing in about:debugging.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const FIREFOX_ID = 'assistant@adhush.app';
const SOURCE = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'extension');

export function firefoxManifest(chrome) {
  const { key, background, ...rest } = chrome; // `key` pins the ID in Chromium browsers only
  return {
    ...rest,
    background: { scripts: [background.service_worker] }, // Firefox has no extension service workers
    browser_specific_settings: {
      // 128: first version with optional_host_permissions.
      gecko: { id: FIREFOX_ID, strict_min_version: '128.0', data_collection_permissions: { required: ['none'] } },
    },
  };
}

export function build(out) {
  fs.mkdirSync(out, { recursive: true });
  for (const f of fs.readdirSync(SOURCE)) if (f !== 'manifest.json') fs.copyFileSync(path.join(SOURCE, f), path.join(out, f));
  const manifest = firefoxManifest(JSON.parse(fs.readFileSync(path.join(SOURCE, 'manifest.json'), 'utf8')));
  fs.writeFileSync(path.join(out, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  if (!process.argv[2]) throw new Error('usage: node scripts/firefox-extension.mjs <output folder>');
  build(process.argv[2]);
}
