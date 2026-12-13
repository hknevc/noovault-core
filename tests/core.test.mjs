/* ============================================================================
 * NooVault çekirdek birim testleri — Node.js (>=18, bağımlılık yok)
 *   node core/tests/core.test.mjs
 *
 * Kapsar: b64/kaos PRNG, AES-GCM/HKDF/PBKDF2, HKNEVC03 dosya + index zarfı,
 * NVTRF2/3 transfer paketi, ECDH anahtar sarmalama, NVDP2 PIN zarfı, NVTOK002
 * MK yuvası, kurtarma anahtarı, NVBYOS1 işaretçisi, BYOS yapılandırma mühürü,
 * SigV4 presign (bağımsız HMAC-SHA256 referansıyla çapraz doğrulama),
 * createTransferStream/decryptTransferStream ve (argon2 yüklenebilirse)
 * HKNEVC01/HKNEVC02/NVTOK002 token yuvası round-trip'leri.
 * ========================================================================== */

// argon2-bundled UMD Node'da `self` + erken wasm init bekler; gömülü wasm'i
// Module.wasmBinary ile besleyerek //argon2.wasm fetch'ini atlarız.
// Tarayıcıda (livelab.html "tam paket" koşucusu) node:* modülleri yoktur —
// argon2 globali sayfanın önceden yüklediği vendor/argon2-bundled.min.js'ten
// gelir; sonuç __NVTEST_DONE kancasıyla raporlanır, process.exit çağrılmaz.
const isNode = typeof process !== 'undefined' && !!(process.versions && process.versions.node);
globalThis.self = globalThis;
let readFileSync = null, fileURLToPath = null;
if (isNode) {
  ({ readFileSync } = await import('node:fs'));
  ({ fileURLToPath } = await import('node:url'));
}
/* vendor/ konumu düz repo düzeninde ../vendor/, core/ alt-dizin
 * düzeninde ../../vendor/ olur — ikisini de sırayla dene. */
const vendorUrl = f => (isNode ? ['../vendor/' + f, '../../vendor/' + f]
  .map(p => new URL(p, import.meta.url))
  .map(u => { try { return readFileSync(u) && u; } catch { return null; } })
  .find(Boolean) : null);
if (isNode) {
  try {
    globalThis.Module = { wasmBinary: readFileSync(vendorUrl('argon2.wasm')) };
  } catch { /* vendor/argon2.wasm yoksa argon2 testleri atlanır */ }
}

const C = await import('../noovault-core.js');
const S = await import('../storage-adapter.js');

let passed = 0, failed = 0, skipped = 0;
const ok = (cond, name) => { if (cond) { passed++; console.log('  ✓ ' + name); } else { failed++; console.error('  ✗ ' + name); } };
const eq = (a, b, name) => ok(JSON.stringify(a) === JSON.stringify(b), name);
const u8eq = (a, b, name) => ok(a instanceof Uint8Array && b instanceof Uint8Array && a.length === b.length && a.every((v, i) => v === b[i]), name);
const skip = name => { skipped++; console.log('  ⊘ ' + name + ' (atlandı — argon2 yok)'); };

const te = new TextEncoder(), td = new TextDecoder();
const rnd = n => { // getRandomValues tek çağrıda en çok 65536 bayt verir
  const b = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536)));
  return b;
};

/* Argon2 — vendor UMD bundle'ı Node'a yüklenebiliyor mu?
 * type:module paketlerinde .js ESM sayılır ve UMD boş namespace döner —
 * createRequire ile CJS yorumlanmasını zorlarız. */
let argon2 = null;
try {
  if (isNode) {
    const { createRequire } = await import('node:module');
    const req = createRequire(import.meta.url);
    const m = req(fileURLToPath(vendorUrl('argon2-bundled.min.js')));
    argon2 = (m.default && m.default.hash) ? m.default : (m.argon2 || m.default || m);
  } else {
    argon2 = (globalThis.argon2 && globalThis.argon2.hash) ? globalThis.argon2 : null;
  }
  if (argon2 && argon2.hash) {
    C.configure({ argon2 });
    const probe = await argon2.hash({ pass: 'x', salt: rnd(16), time: 1, mem: 32, hashLen: 16, parallelism: 1, type: argon2.ArgonType.Argon2id });
    if (!(probe.hash instanceof Uint8Array) || probe.hash.length !== 16) argon2 = null;
  } else argon2 = null;
} catch { argon2 = null; }
console.log(argon2 ? 'argon2: yüklü (v1/v2 testleri aktif)' : 'argon2: yüklenemedi — v1/v2 testleri atlanacak');

/* ── 1. Bayt yardımcıları ── */
{
  const b = rnd(4097);
  u8eq(C.b64ToU8(C.u8ToB64(b)), b, 'b64 round-trip');
  u8eq(C._b64urlToU8(C._b64url(b)), b, 'b64url round-trip');
  eq(await C.nvSha256Hex(te.encode('abc')), await C.nvSha256Hex(te.encode('abc')), 'nvSha256Hex deterministik');
}

/* ── 2. Kaos PRNG ── */
{
  const seed = rnd(16), data = rnd(5000), orig = data.slice();
  C.chaosScramble(data, seed);
  ok(data.some((v, i) => v !== orig[i]), 'chaosScramble veriyi değiştirir');
  C.chaosUnscramble(data, seed);
  u8eq(data, orig, 'chaos scramble→unscramble birebir');
  const a = orig.slice(), b2 = orig.slice();
  C.chaosScrambleJS(a, seed);
  C.chaosUnscrambleJS(a, seed);
  u8eq(a, orig, 'unscrambleJS ters işlem');
  C.chaosUnscrambleLegacyJS(b2, seed); // eski-seed geri alma, düz veriyi bozar
  ok(b2.some((v, i) => v !== orig[i]), 'legacy seed farklı akış üretir');
}

/* ── 3. HKNEVC03 (PBKDF2 katmanı) ── */
{
  const mk = rnd(32), id = 'file-1', plain = rnd(100_000);
  const enc = await C.encryptBytesV3(plain, mk, id);
  ok(C.hasMagic3Bytes(enc), 'HKNEVC03 sihirli bayt');
  u8eq(await C.decryptBytesV3(enc, mk, id), plain, 'V3 dosya round-trip');
  await C.decryptBytesV3(enc, rnd(32), id).then(() => ok(false, 'yanlış MK reddedilir'))
    .catch(() => ok(true, 'yanlış MK reddedilir'));

  const idxObj = { version: '1.0', updated_at: new Date().toISOString(), items: [{ id: 'x', name: 'a.webp' }] };
  const env = await C.buildIndexV3Bytes(te.encode(JSON.stringify(idxObj)), mk, 'pw', 'pp');
  const { index, mk: mk2 } = await C.unlockIndexV3(env, 'pw', 'pp');
  eq(index.items[0].name, 'a.webp', 'V3 index payload round-trip');
  u8eq(mk2, mk, 'V3 index MK unwrap');
  const idx2 = await C.openIndexV3WithMk(env, mk);
  eq(idx2.items.length, 1, 'V3 index openWithMk');
  await C.unlockIndexV3(env, 'yanlış', 'pp').then(() => ok(false, 'yanlış parola'))
    .catch(() => ok(true, 'yanlış parola reddedilir'));
}

/* ── 4. NVTRF transfer paketi ── */
{
  const fk = rnd(32), file = rnd(200_000);
  const blob = await C.nvlSealWithKey(file, 'evrak.pdf', 'application/pdf', fk, 'açıklama', 1);
  ok(blob.slice(0, 7).every((v, i) => v === C.TRF_MAGIC3[i]), 'NVTRF3 flags>0');
  const o = await C.nvlOpenWithKey(blob, fk);
  ok(o.viewOnly && o.name === 'evrak.pdf' && o.desc === 'açıklama', 'NVTRF3 meta');
  u8eq(o.bytes, file, 'NVTRF3 içerik round-trip');

  const blob2 = await C.nvlSealWithKey(file, 'x.bin', '', fk, '', 0);
  ok(blob2.slice(0, 7).every((v, i) => v === C.TRF_MAGIC2[i]), 'NVTRF2 flags=0 (geriye uyum)');
  const o2 = await C.nvlOpenWithKey(blob2, fk);
  ok(!o2.viewOnly, 'NVTRF2 viewOnly=0');
}

/* ── 5. ECDH anahtar sarmalama ── */
{
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const privJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const pubJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const fk = rnd(32);
  const wrapped = await C.nvlWrapKey(pubJwk, fk, 'not metni', pubJwk, 'dosya.zip');
  const out = await C.nvlUnwrapKey(wrapped, privJwk);
  u8eq(out, fk, 'ECDH wrap/unwrap dosya anahtarı');
  const meta = await C.nvlUnwrapMeta(wrapped, privJwk, false);
  eq(meta.d, 'not metni', 'alıcı notu');
  const smeta = await C.nvlUnwrapMeta(wrapped, privJwk, true);
  eq(smeta.n, 'dosya.zip', 'gönderen arşiv kopyası (dosya adı)');
}

/* ── 6. NVDP2 PIN zarfı + ack ── */
{
  const dk = rnd(32), w = await C.dropWrapKey(dk, '4829');
  u8eq(await C.dropUnwrapKey(w, '4829'), dk, 'NVDP2 PIN round-trip');
  await C.dropUnwrapKey(w, '0000').then(() => ok(false, 'yanlış PIN')).catch(() => ok(true, 'yanlış PIN reddedilir'));
  const ack = await C.nvAckProof(dk, 42, 'ab'.repeat(32));
  ok(/^[0-9a-f]{64}$/.test(ack), 'nvAckProof 64-hex');
}

/* ── 7. Kurtarma anahtarı + token kimliği ── */
{
  const mk = rnd(32);
  u8eq(C.recoveryToMk(C.mkToRecovery(mk)), mk, 'RC- kurtarma anahtarı round-trip');
  const id1 = await C.nvlDeriveTokenIdentity('NV-TEST-TOKEN-1');
  const id2 = await C.nvlDeriveTokenIdentity('NV-TEST-TOKEN-1');
  eq(id1.x, id2.x, 'nvlDeriveTokenIdentity deterministik');
  ok(id1.d && id1.kty === 'EC', 'token kimliği EC JWK');
}

/* ── 8. NVBYOS1 işaretçisi + BYOS yapılandırma zarfı ── */
{
  const fk = rnd(32);
  const ptr = await C.nvlSealByosPointer({ u: 'https://r2.example.com/b/o?sig=1', k: 'nvl/x.evc', s: 'a'.repeat(64) }, fk);
  ok(C.nvlIsByosPointer(ptr), 'NVBYOS1 sihirli bayt');
  const p = await C.nvlOpenByosPointer(ptr, fk);
  eq(p.k, 'nvl/x.evc', 'NVBYOS1 payload');

  const mk = rnd(32);
  const cfg = { mode: 'byos_s3', s3: { endpoint: 'https://acc.r2.cloudflarestorage.com', region: 'auto', bucket: 'my', accessKeyId: 'AK', secretAccessKey: 'SK' } };
  const sealed = await S.sealByosConfig(mk, cfg);
  eq((await S.openByosConfig(mk, sealed)).s3.bucket, 'my', 'BYOS cfg mühür/aç');
  await S.openByosConfig(rnd(32), sealed).then(() => ok(false, 'yanlış anahtar')).catch(() => ok(true, 'yanlış anahtar reddedilir'));
}

/* ── 9. SigV4 presign — bağımsız HMAC referansıyla çapraz doğrulama ── */
{
  // Saf-JS HMAC-SHA256 referansı (test içi, çekirdekten bağımsız)
  const hmacRef = async (key, msg) => {
    const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', k, typeof msg === 'string' ? te.encode(msg) : msg));
  };
  const cfg = { endpoint: 'https://abc123.r2.cloudflarestorage.com', region: 'auto', bucket: 'b1', objectKey: 'nvl/x.evc', accessKeyId: 'AKID', secretAccessKey: 'SECRET', method: 'PUT', ttlSeconds: 900, now: new Date('2026-12-11T12:00:00Z') };
  const url = await S.s3Presign(cfg);
  const u = new URL(url);
  ok(u.host === 'abc123.r2.cloudflarestorage.com' && u.pathname === '/b1/nvl/x.evc', 'presign host+path');
  ok(u.searchParams.get('X-Amz-Algorithm') === 'AWS4-HMAC-SHA256', 'algoritma parametresi');
  ok(u.searchParams.get('X-Amz-Date') === '20261211T120000Z', 'X-Amz-Date formatı');

  // Canonical request'i yeniden kur, imzayı bağımsız zincirle doğrula
  const q = [...u.searchParams.entries()].filter(([k]) => k !== 'X-Amz-Signature')
    .sort(([a], [b]) => a < b ? -1 : 1).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
  const canonical = `PUT\n/b1/nvl/x.evc\n${q}\nhost:${u.host}\n\nhost\nUNSIGNED-PAYLOAD`;
  const scope = '20261211/auto/s3/aws4_request';
  const sts = `AWS4-HMAC-SHA256\n20261211T120000Z\n${scope}\n${await S.sha256Hex(te.encode(canonical))}`;
  const kD = await hmacRef(te.encode('AWS4SECRET'), '20261211');
  const kR = await hmacRef(kD, 'auto');
  const kS = await hmacRef(kR, 's3');
  const kX = await hmacRef(kS, 'aws4_request');
  const sig = [...await hmacRef(kX, sts)].map(x => x.toString(16).padStart(2, '0')).join('');
  eq(u.searchParams.get('X-Amz-Signature'), sig, 'SigV4 imzası bağımsız zincirle birebir');
}

/* ── 10. Akış API'leri ── */
{
  const fk = rnd(32);
  async function* src() { yield rnd(1000); yield rnd(1000); yield rnd(500); }
  const { blob, fileKey, size } = await C.createTransferStream({ name: 's.bin', mime: 'application/octet-stream', desc: '', flags: 0, fileKey: fk }, src());
  ok(size === blob.length, 'createTransferStream boyut');
  const out = await C.decryptTransferStream(blob, fileKey, { chunkSize: 700 });
  eq(out.size, 2500, 'decryptTransferStream boyut');
  let got = 0; for await (const c of out.chunks()) got += c.length;
  eq(got, 2500, 'parçalı okuma toplamı');
}

/* ── 11. Argon2'ye bağlı yollar (v1/v2/token) ── */
if (argon2) {
  const pw = 'parola', pp = 'pepper';
  const plain = rnd(60_000);
  const v1 = await C.encryptVault(plain, pw, pp);
  ok(C.hasMagicBytes(v1), 'HKNEVC01 sihirli bayt');
  u8eq(await C.decryptVault(v1, pw, pp), plain, 'V1 encryptVault→decryptVault');
  // accept ölçütü içerik imzası denetler (uygulamada görsel/JSON imzası denenir)
  const sig = te.encode('NOOVAULT-DATA:'); const signed = new Uint8Array(sig.length + 500); signed.set(sig); signed.set(rnd(500), sig.length);
  const v1s = await C.encryptVault(signed, pw, pp);
  const opened = await C.openFileVariants(v1s, pw, pp, b => (b[0] === 0x4E && b[1] === 0x4F) ? b : null);
  u8eq(opened, signed, 'V1 openFileVariants (imza-ölçütlü)');

  const mk = rnd(32);
  const v2 = await C.encryptBytesV2(plain, mk, 'id-9');
  ok(C.hasMagic4Bytes(v2), 'EVC04 sihirli bayt (yeni yazım)');
  ok(td.decode(v2.slice(0, 5)) === 'EVC04', 'EVC04 sihir metni');
  const { bytes: raw, chaosSeed } = await C.aesDecryptV2(v2, mk, 'id-9');
  const c = raw.slice(); C.chaosUnscramble(c, chaosSeed);
  u8eq(c, plain, 'EVC04 dosya round-trip');

  // Eski HKNEVC02 salt-okunur: gövde aynı, sihir farklı — sihri geri yazarak
  // geçerli bir v2 vektörü üretilir.
  const legacy2 = v2.slice(); legacy2.set(C.MAGIC2, 0);
  ok(C.hasMagic2Bytes(legacy2) && C.hasV2FamilyBytes(legacy2), 'HKNEVC02 sihirli bayt tanınır');
  const leg = await C.aesDecryptV2(legacy2, mk, 'id-9');
  const lc = leg.bytes.slice(); C.chaosUnscramble(lc, leg.chaosSeed);
  u8eq(lc, plain, 'HKNEVC02 legacy dosya çözümü');

  // HKNEVC03 (PBKDF2 free-tier) salt-okunur yol — yazıcı test için tutulur
  const v3 = await C.encryptBytesV3(plain, mk, 'id-9');
  ok(C.hasMagic3Bytes(v3), 'HKNEVC03 sihirli bayt');
  u8eq(await C.decryptBytesV3(v3, mk, 'id-9'), plain, 'HKNEVC03 legacy dosya çözümü');

  const idxObj = { version: '1.0', updated_at: '', items: [{ id: 'i' }] };
  const env2 = await C.buildIndexV2Bytes(te.encode(JSON.stringify(idxObj)), mk, pw, pp);
  ok(C.hasMagic4Bytes(env2) && C.hasIdxMagicBytes(env2), 'EVC04 index sihri');
  const { index, mk: mk3 } = await C.unlockIndexV2(env2, pw, pp);
  eq(index.items[0].id, 'i', 'EVC04 index round-trip');
  u8eq(mk3, mk, 'EVC04 MK unwrap');

  // Eski HKNEVC02 index zarfı salt-okunur
  const legIdx = env2.slice(); legIdx.set(C.MAGIC2, 0);
  const lr = await C.unlockIndexV2(legIdx, pw, pp);
  eq(lr.index.items[0].id, 'i', 'HKNEVC02 legacy index çözümü');
  // HKNEVC03 index zarfı salt-okunur
  const env3 = await C.buildIndexV3Bytes(te.encode(JSON.stringify(idxObj)), mk, pw, pp);
  const r3 = await C.unlockIndexV3(env3, pw, pp);
  eq(r3.index.items[0].id, 'i', 'HKNEVC03 legacy index çözümü');
  const any3 = await C.unlockIndexAny(env3, pw, pp);
  eq(any3.index.items[0].id, 'i', 'unlockIndexAny → V3 yolu');

  const tokEnv = await C.tokenWrapIndex2(env2, 'NV-TOK-1', mk);
  ok(C.hasTokenEnv2Bytes(tokEnv), 'NVTOK002 sihirli bayt');
  const viaMk = await C.maybeTokenUnwrap(tokEnv, '', mk);
  ok(C.hasMagic4Bytes(viaMk), 'NVTOK002 MK yuvası açılımı');
  const viaTok = await C.maybeTokenUnwrap(tokEnv, 'NV-TOK-1', null);
  ok(C.hasMagic4Bytes(viaTok), 'NVTOK002 token yuvası açılımı');
  await C.maybeTokenUnwrap(tokEnv, 'NV-BAD', null).then(() => ok(false, 'yanlış token')).catch(() => ok(true, 'yanlış token reddedilir'));

  const evc = await C.createVaultIndex(idxObj, { mk, password: pw, pepper: pp, tier: 'full', token: 'NV-TOK-1' });
  const un = await C.unlockVaultIndex(evc, { token: 'NV-TOK-1', password: pw, pepper: pp });
  eq(un.index.items[0].id, 'i', 'createVaultIndex→unlockVaultIndex (token+parola)');
} else {
  for (const n of ['HKNEVC01 round-trip', 'HKNEVC02 round-trip', 'V2 index', 'NVTOK002']) skip(n);
}

/* ── 12. Paket sınır kontrolleri + BYOS doğrulama (güvenlik sertleştirme) ── */
{
  const fk = rnd(32);
  const wrapBlob = async pl => {
    const iv = rnd(12);
    const ct = await C.aesGcmRaw(fk, iv, pl, true);
    const b = new Uint8Array(C.TRF_MAGIC3.length + 12 + ct.length);
    b.set(C.TRF_MAGIC3); b.set(iv, C.TRF_MAGIC3.length); b.set(ct, C.TRF_MAGIC3.length + 12);
    return b;
  };
  // nl = 0xFFFFFFFF → kontrollü hata (RangeError değil)
  {
    const pl = new Uint8Array(16); new DataView(pl.buffer).setUint32(0, 0xFFFFFFFF, true);
    await C.nvlOpenWithKey(await wrapBlob(pl), fk)
      .then(() => ok(false, 'bozuk nl kabul edildi'))
      .catch(e => ok(/bozuk|uzunluk|biçim/.test(e.message), 'NVTRF3 taşan ad uzunluğu kontrollü reddedilir'));
  }
  // pl çok kısa (4B) → kontrollü hata
  await C.nvlOpenWithKey(await wrapBlob(rnd(4)), fk)
    .then(() => ok(false, 'kısa paket kabul edildi'))
    .catch(e => ok(/bozuk|uzunluk|biçim/.test(e.message), 'NVTRF3 kısa başlık kontrollü reddedilir'));
  // ml taşması: nl=4, ml=devasa
  {
    const pl = new Uint8Array(64); const dv = new DataView(pl.buffer);
    dv.setUint32(0, 4, true); dv.setUint32(8, 0x7FFFFFFF, true);
    await C.nvlOpenWithKey(await wrapBlob(pl), fk)
      .then(() => ok(false, 'bozuk ml kabul edildi'))
      .catch(e => ok(/bozuk|uzunluk|biçim/.test(e.message), 'NVTRF3 taşan mime uzunluğu reddedilir'));
  }
  // v3 flags + dl taşması: geçerli nl/ml, dl = devasa
  {
    const pl = new Uint8Array(64); const dv = new DataView(pl.buffer);
    dv.setUint32(0, 2, true); dv.setUint32(6, 2, true);
    dv.setUint32(12, 1, true); dv.setUint32(16, 0x7FFFFFFF, true);
    await C.nvlOpenWithKey(await wrapBlob(pl), fk)
      .then(() => ok(false, 'bozuk dl kabul edildi'))
      .catch(e => ok(/bozuk|uzunluk|biçim/.test(e.message), 'NVTRF3 taşan açıklama uzunluğu reddedilir'));
  }
}

{
  // BYOS — u/s alan doğrulaması
  const fkB = rnd(32);
  const seal = p => C.nvlSealByosPointer(p, fkB);
  await C.nvlOpenByosPointer(await seal({ u: 'http://b.example/o', k: 'k', s: '0'.repeat(64) }), fkB)
    .then(() => ok(false, 'http:// BYOS kabul edildi'))
    .catch(e => ok(/https/.test(e.message), 'BYOS http:// URL reddedilir'));
  await C.nvlOpenByosPointer(await seal({ u: 'https://127.0.0.1/o', k: 'k', s: '0'.repeat(64) }), fkB)
    .then(() => ok(false, 'loopback BYOS kabul edildi'))
    .catch(e => ok(/yerel|özel|localhost/i.test(e.message), 'BYOS özel/loopback hedef reddedilir'));
  await C.nvlOpenByosPointer(await seal({ u: 'https://169.254.169.254/latest/meta', k: 'k', s: '0'.repeat(64) }), fkB)
    .then(() => ok(false, 'metadata BYOS kabul edildi'))
    .catch(e => ok(/yerel|özel/i.test(e.message), 'BYOS metadata IP reddedilir'));
  await C.nvlOpenByosPointer(await seal({ u: 'https://b.example/o', k: 'k', s: 'kisa' }), fkB)
    .then(() => ok(false, 'bozuk sha kabul edildi'))
    .catch(e => ok(/SHA-256/i.test(e.message), 'BYOS eksik/bozuk SHA-256 reddedilir'));

  // resolveByosPointer — fetch mock ile uçtan uca: sha uyuşmazlığı → red, eşleşme → içerik
  const realFetch = globalThis.fetch;
  const fakeBody = rnd(256);
  globalThis.fetch = async () => new Response(fakeBody.slice(), { status: 200 });
  try {
    const goodSha = await C.nvSha256Hex(fakeBody);
    await C.resolveByosPointer(await seal({ u: 'https://b.example/o', k: 'k', s: '0'.repeat(64) }), fkB)
      .then(() => ok(false, 'uyuşmayan sha kabul edildi'))
      .catch(e => ok(/bütünlük|SHA-256/i.test(e.message), 'BYOS SHA-256 uyuşmazlığı çözüm öncesi reddedilir'));
    u8eq(await C.resolveByosPointer(await seal({ u: 'https://b.example/o', k: 'k', s: goodSha }), fkB),
      fakeBody, 'BYOS doğrulanmış indirme round-trip');
  } finally { globalThis.fetch = realFetch; }
}

{
  // Ortak varyant hattı — 9 taban aday + deflate genişlemesi
  const cands = [...C.contentVariantBase(rnd(64), rnd(16))];
  ok(cands.length === 9 && cands[0].label === 'kaos×1' && cands[1].label === 'kaossuz',
    'contentVariantBase 9 taban aday (1,0,2,3,4 + eskiJS)');

  // ecMul skaler körleme — aynı token her zaman aynı kimliği üretir (körleme içseldir)
  const idA = await C.nvlDeriveTokenIdentity('NV-TEST-123');
  const idB = await C.nvlDeriveTokenIdentity('NV-TEST-123');
  eq([idA.x, idA.y, idA.d], [idB.x, idB.y, idB.d], 'nvlDeriveTokenIdentity deterministik (körlemeli ecMul)');
}

if (argon2) {
  /* decryptVaultFile ↔ openFileVariants aynı ortak hattı kullanır:
   * v1 (HKNEVC01) dosyası iki açıcı da aynı içeriği vermeli */
  const pw = 'varyant-parola', pp = 'pp';
  const plain = te.encode('parite testi içeriği 0123456789');
  const v1 = await C.encryptBytes(plain.slice(), pw, pp);
  const viaVf = await C.decryptVaultFile(v1, { password: pw, pepper: pp }, b => b.slice());
  const viaFv = await C.openFileVariants(v1, pw, pp, b => b.slice());
  u8eq(viaVf, viaFv, 'decryptVaultFile ↔ openFileVariants parite (v1)');
  u8eq(viaVf, plain, 'v1 içerik doğruluğu');
  // EVC04 dosyası da aynı hat üzerinden açılır
  const mk = rnd(32);
  const v2 = await C.encryptBytesV2(plain.slice(), mk, 'parite-id');
  const viaVf2 = await C.decryptVaultFile(v2, { mk }, b => b.slice(), 'parite-id');
  u8eq(viaVf2, plain, 'decryptVaultFile EVC04 içerik (ortak hat)');
} else skip('varyant paritesi (argon2 yok)');

if (argon2) {
  /* ── 12b. EVC04 öğe açma dalı — GZIP/WEBP yükler (decryptItem regresyonu) ──
   * Kök neden (v1.0.14/15): ui.js decryptItem dal seçiminde yalnız
   * hasMagic2Bytes (HKNEVC02) kontrol ediliyordu — yeni mühürlenen her
   * dosya EVC04 olduğundan v1 parola yoluna düşüp 'Çözülemedi.' veriyordu.
   * Doğru predikat: hasV2FamilyBytes (HKNEVC02 + EVC04). */
  const mk = rnd(32);
  const gz = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, ...rnd(96)]);
  const wp = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x18, 0x00, 0x00, 0x00,
    0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20, ...rnd(16)]);
  const isGz = b => b.length > 2 && b[0] === 0x1f && b[1] === 0x8b;
  const isImg = b => b.length >= 12 && (
    (b[0] === 0x52 && b[1] === 0x49 && b[8] === 0x57 && b[11] === 0x50) ||
    (b[0] === 0xff && b[1] === 0xd8) || (b[0] === 0x89 && b[1] === 0x50));
  /* decryptItem eşdeğeri: dal seçimi + aesDecryptV2 + contentVariants + accept */
  const openItem = async (enc, id, accept) => {
    if (C.hasMagic3Bytes(enc)) return C.decryptBytesV3(enc, mk, id);
    if (!C.hasV2FamilyBytes(enc)) return null; // v1 yolu — bu test kapsamı dışı
    const { bytes: raw, chaosSeed } = await C.aesDecryptV2(enc, mk, id);
    try {
      for await (const v of C.contentVariants(raw, chaosSeed)) {
        if (accept(v.b)) return v.b;
      }
      return null;
    } finally { chaosSeed.fill(0); }
  };
  for (const [label, payload, accept] of [['GZIP', gz, isGz], ['WEBP', wp, isImg]]) {
    const enc = await C.encryptBytesV2(payload.slice(), mk, `item-${label}`);
    ok(C.hasMagic4Bytes(enc), `${label} öğe EVC04 olarak mühürlendi`);
    ok(!C.hasMagic2Bytes(enc) && C.hasV2FamilyBytes(enc),
      `${label}: yalnız hasV2FamilyBytes doğru dalı seçer (hasMagic2Bytes EVC04'ü görmez)`);
    const got = await openItem(enc, `item-${label}`, accept);
    ok(got !== null, `${label}: kayıt varyantlardan çözüldü`);
    u8eq(got, payload, `${label}: yük birebir geri geldi`);
  }
  /* NVTOK002 zarfı → index → kayıt çözümü (seal → open → decryptRecord) */
  const token = rnd(32);
  const idxBytes = await C.buildIndexV2Bytes(
    te.encode(JSON.stringify({ items: [{ id: 'item-GZIP', vault_file: 'data/item-GZIP.evc' }] })),
    mk, 'parola', 'biber');
  const env = await C.tokenWrapIndex2(idxBytes, token, mk);
  ok(C.hasTokenEnv2Bytes(env), 'NVTOK002 zarf sihri tanındı');
  u8eq(await C.tokenUnwrapIndex2Token(env, token), idxBytes, 'NVTOK002 token yuvası → index');
  u8eq(await C.tokenUnwrapIndex2Mk(env, mk), idxBytes, 'NVTOK002 mk yuvası → index');
  const idxObj = await C.openIndexV2WithMk(await C.maybeTokenUnwrap(env, token, null), mk);
  const got2 = await openItem(await C.encryptBytesV2(gz.slice(), mk, idxObj.items[0].id),
    idxObj.items[0].id, isGz);
  u8eq(got2, gz, 'NVTOK002 → seal → open → decryptRecord uçtan uca (GZIP)');
} else skip('EVC04 GZIP/WEBP + NVTOK002 uçtan uca (argon2 yok)');

/* ── 13. Öz-test ── */
ok(await C.selfTest() === true, 'core selfTest()');

console.log(`\n${passed} geçti, ${failed} kaldı, ${skipped} atlandı`);
if (typeof globalThis.__NVTEST_DONE === 'function') {
  globalThis.__NVTEST_DONE({ passed, failed, skipped });
}
if (isNode) process.exit(failed ? 1 : 0);
