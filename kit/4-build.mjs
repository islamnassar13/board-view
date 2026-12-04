// Encrypt a content file (HTML or any text) into one self-contained page.
// Usage:  PASS="your long passphrase" node build.mjs content.html out.html
//    or:  node build.mjs content.html out.html --pass-file pass.txt
// Dial gate (numeric code, at least 6 digits):
//         PASS="482915" node build.mjs content.html out.html --dial [--note "footer text"]
// Scheme: PBKDF2-SHA256 (600000 iterations) -> AES-256-GCM. Needs Node 18+.
import fs from 'node:fs';
import { webcrypto as c } from 'node:crypto';

const args = process.argv.slice(2);
const dial = args.includes('--dial');
const ni = args.indexOf('--note');
const note = ni !== -1 ? args[ni + 1] : '';
const pf = args.indexOf('--pass-file');
let pass = process.env.PASS || '';
if (pf !== -1) pass = fs.readFileSync(args[pf + 1], 'utf8').replace(/\r?\n$/, '');
const [inp, out] = args.filter((a, i) => a !== '--pass-file' && a !== '--dial' && a !== '--note' && !(pf !== -1 && i === pf + 1) && !(ni !== -1 && i === ni + 1));
if (!inp || !out || !pass) {
  console.error('Usage: PASS="..." node build.mjs content.html out.html   (or --pass-file pass.txt)');
  process.exit(1);
}
if (dial && !/^\d{6,}$/.test(pass)) { console.error('Dial gate needs a numeric code of at least 6 digits.'); process.exit(1); }
if (!dial && pass.length < 12) console.error('Warning: passphrase is short. Use 12+ characters or 4 random words.');

const enc = new TextEncoder();
const salt = c.getRandomValues(new Uint8Array(16));
const iv = c.getRandomValues(new Uint8Array(12));
const km = await c.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
const key = await c.subtle.deriveKey(
  { name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
  km, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const ct = new Uint8Array(await c.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(fs.readFileSync(inp, 'utf8'))));
const b64 = u => Buffer.from(u).toString('base64');
const esc = s => s.replace(/[&<>]/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[ch]));
const tpl = fs.readFileSync(new URL(dial ? './dial.template.html' : './template.html', import.meta.url), 'utf8')
  .replace('__N__', String(pass.length)).replace('__N__', String(pass.length)).replace('__FOOT__', esc(note))
  .replace('__S__', b64(salt)).replace('__I__', b64(iv)).replace('__C__', b64(ct));
fs.writeFileSync(out, tpl);
console.log('OK ->', out, '(' + tpl.length + ' bytes)');
