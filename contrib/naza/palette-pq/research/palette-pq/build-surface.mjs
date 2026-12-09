/** Bundle trusted local presentation assets into one offline HTML deliverable. */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const read = filename => readFileSync(new URL(filename, import.meta.url), 'utf8');
const cspHash = source => "'sha256-" + createHash('sha256').update(source).digest('base64') + "'";
const css = read('surface.css');
const data = read('validation-data.js');
const script = read('surface.js');
// Build inputs are repository-controlled files, not uploaded HTML or model text.
if (/<\/style/i.test(css) || /<\/script/i.test(data) || /<\/script/i.test(script)) {
  throw new Error('Unexpected HTML closing tag in bundled asset');
}
let html = read('surface.html');
const replacements = [
  ['<link rel="stylesheet" href="surface.css">', '<style>' + css + '</style>'],
  ['  <script defer src="validation-data.js"></script>\n', ''],
  ['  <script defer src="surface.js"></script>\n', ''],
  ["script-src 'self'; style-src 'self'", 'script-src ' + cspHash(data) + ' ' + cspHash(script) + '; style-src ' + cspHash(css)],
  ['</body>', '<script>' + data + '</script>\n<script>' + script + '</script>\n</body>'],
];
for (const [before, after] of replacements) {
  if (html.split(before).length !== 2) throw new Error('Unexpected surface template');
  html = html.replace(before, () => after);
}
writeFileSync(new URL('surface-standalone.html', import.meta.url), html);
console.log('Built surface-standalone.html with inline asset hashes and no external dependencies.');
