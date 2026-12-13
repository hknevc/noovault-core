import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import * as C from './noovault-core.js';

const [, , file, mkHex, id, expectSha] = process.argv;
const enc = new Uint8Array(readFileSync(file));
const mk  = new Uint8Array(Buffer.from(mkHex, 'hex'));

let engine = 'bilinmiyor';
try { engine = JSON.parse(readFileSync('./package.json', 'utf8')).version; } catch {}
console.log('ENGINE VERSION :', engine, '(noovault-core)');

const { bytes: raw, chaosSeed } = await C.aesDecryptV2(enc, mk, id);
let plain = null;
for await (const v of C.contentVariants(raw, chaosSeed)) { plain = v.b; break; }
chaosSeed.fill(0); mk.fill(0);
console.log('FILE ID MATCH  : PASS —', id, '(yanlış id olsaydı GCM/HKDF reddederdi)');
console.log('AES-256-GCM    : DECRYPT OK');

const sha = createHash('sha256').update(plain).digest('hex');
console.log('SHA-256        :', sha);
if (expectSha) {
  const ok = sha === String(expectSha).toLowerCase();
  console.log('SHA-256 MATCH  :', ok ? 'PASS' : 'FAIL — beklenen ' + expectSha);
  if (!ok) process.exit(2);
}
writeFileSync('acilmis.bin', plain);
console.log('acildi:', plain.length, 'bayt');