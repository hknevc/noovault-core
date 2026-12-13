/* ============================================================================
 * NooVault Çekirdeği — saf ES modülü (DOM bağımsız)
 * ----------------------------------------------------------------------------
 * app.js'teki kripto/konteyner katmanının çerçevesiz çıkarımıdır.
 * Tarayıcı (Web Worker dahil), Tauri ve Node.js (>=18) ortamlarında aynen çalışır;
 * yalnızca şu Web standardlarına dayanır: WebCrypto, TextEncoder/Decoder,
 * Uint8Array, (isteğe bağlı) CompressionStream/DecompressionStream.
 *
 * SIFIR-BİLGİ: Bu modül hiçbir ağ çağrısı yapmaz, hiçbir düz anahtarı/parolayı
 * dışarı göndermez. Argon2id için dışarıdan bir implementasyon enjekte edilir
 * (tarayıcıda vendor/argon2-bundled.min.js'in global `argon2` nesnesi otomatik
 * algılanır).
 *
 * Tel biçimleri app.js ile birebir aynıdır:
 *   HKNEVC01 — Argon2id(parola+pepper) → AES-128-GCM + kaotik katman (v1)
 *   HKNEVC02 — MK + Argon2id KEK zarfı, HKDF dosya anahtarları + kaos (v2)
 *   HKNEVC03 — MK + PBKDF2 KEK zarfı, HKDF dosya anahtarları, kaos yok (v3)
 *   NVTOK001/002 — index.evc token/MK zarfları
 *   NVTRF1/2/3 — NVL transfer & konuk linki paketi
 *   NVDP1/2 — PIN'e sarılı konuk anahtarı
 *   NVBYOS1 — BYOS işaretçi paketi (gerçek blob kullanıcının S3/R2'sinde)
 * ========================================================================== */

/* ─── Ortam yardımcıları ─────────────────────────────────────────────────── */

const _te = new TextEncoder();
const _td = new TextDecoder();
const _crypto = globalThis.crypto;

if (!_crypto || !_crypto.subtle) {
  throw new Error('NooVaultCore: WebCrypto (crypto.subtle) bu ortamda yok.');
}

/* ─── Sabitler ────────────────────────────────────────────────────────────── */

export const MAGIC = new Uint8Array([0x48, 0x4b, 0x4e, 0x45, 0x56, 0x43, 0x30, 0x31]); // "HKNEVC01"
export const SALT_LEN = 16;
export const NONCE_LEN = 12;
export const HEADER_LEN = 8 + SALT_LEN + NONCE_LEN; // 36
export const GCM_TAG_LEN = 16;

export const ARGON_TIME = 3;
export const ARGON_MEM = 65536;      // 64 MiB
export const ARGON_HASHLEN = 32;
export const ARGON_PARALLELISM = 1;

export const MAGIC2 = new Uint8Array([0x48, 0x4b, 0x4e, 0x45, 0x56, 0x43, 0x30, 0x32]); // "HKNEVC02"
/* EVC04 — güncel .evc standardı: HKNEVC02 hattıyla birebir aynı gövde
 * (Argon2id KEK → MK zarfı → HKDF dosya anahtarları → kaos → AES-256-GCM),
 * yalnızca sihirli bayt değişir. HKNEVC02/03 okuma yolları korunur. */
export const MAGIC4 = new Uint8Array([0x45, 0x56, 0x43, 0x30, 0x34, 0x00, 0x00, 0x00]); // "EVC04" + NUL pad
export const V2_KEK_SALT_LEN = 16;
export const V2_WRAP_LEN = 32 + GCM_TAG_LEN;                                        // 48
export const V2_FILE_HEADER_LEN = 8 + NONCE_LEN;                                    // 20
export const V2_INDEX_HEADER_LEN = 8 + V2_KEK_SALT_LEN + NONCE_LEN + V2_WRAP_LEN + NONCE_LEN; // 96
export const V2_INFO_FILE = 'hknevc:v2:file:';
export const V2_INFO_INDEX = 'hknevc:v2:index';

export const MAGIC3 = new Uint8Array([0x48, 0x4b, 0x4e, 0x45, 0x56, 0x43, 0x30, 0x33]); // "HKNEVC03"
export const V3_PBKDF2_ITER = 120000;
export const V3_INFO_FILE = 'hknevc:v3:file:';
export const V3_INFO_INDEX = 'hknevc:v3:index';

export const TOKENV_MAGIC = new Uint8Array([0x4E, 0x56, 0x54, 0x4F, 0x4B, 0x30, 0x30, 0x31]); // "NVTOK001"
export const TOKENV_HDR = 8 + 16 + 12;
export const TOKENV2_MAGIC = new Uint8Array([0x4E, 0x56, 0x54, 0x4F, 0x4B, 0x30, 0x30, 0x32]); // "NVTOK002"
export const TOKENV2_HDR = 8 + 16 + 12 + 48 + 12 + 48 + 12; // = 156

export const TRF_MAGIC = new Uint8Array([0x4E, 0x56, 0x54, 0x52, 0x46, 0x31, 0x7C]);  // "NVTRF1|"
export const TRF_MAGIC2 = new Uint8Array([0x4E, 0x56, 0x54, 0x52, 0x46, 0x32, 0x7C]); // "NVTRF2|" — şifreli açıklama
export const TRF_MAGIC3 = new Uint8Array([0x4E, 0x56, 0x54, 0x52, 0x46, 0x33, 0x7C]); // "NVTRF3|" — v2 + flags u32 (bit0: viewOnly)

export const DROP_MAGIC = new Uint8Array([0x4E, 0x56, 0x44, 0x50, 0x31]);  // "NVDP1"
export const DROP_MAGIC2 = new Uint8Array([0x4E, 0x56, 0x44, 0x50, 0x32]); // "NVDP2"
const DROP_ZERO_IV = new Uint8Array(12);

export const BYOS_MAGIC = new Uint8Array([0x4E, 0x56, 0x42, 0x59, 0x4F, 0x53, 0x31]); // "NVBYOS1"

/* P-256 eğri sabitleri (NVL kimlik türetimi — token'dan ECDH çifti) */
const P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFFn;
const P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;
const P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296n;
const P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5n;

/* ─── Enjekte edilebilir implementasyonlar ─────────────────────────────────
 * argon2: vendor/argon2-bundled.min.js globali; Node/SDK'da dışarıdan verilir.
 * chaos*: WASM hızlandırıcı (vendor/hknevc_core.wasm) isteğe bağlı — yoksa
 *         bit-bit aynı JS referansı kullanılır. */

let _argon2 = null;
let _chaosScrambleImpl = null;
let _chaosUnscrambleImpl = null;

export function configure(opts = {}) {
  if (opts.argon2) _argon2 = opts.argon2;
  if (opts.chaosScramble) _chaosScrambleImpl = opts.chaosScramble;
  if (opts.chaosUnscramble) _chaosUnscrambleImpl = opts.chaosUnscramble;
}

function argon2Impl() {
  const a = _argon2 || globalThis.argon2;
  if (!a || !a.hash) {
    throw new Error('Argon2 kütüphanesi yok — configure({argon2}) ile enjekte edin veya vendor/argon2-bundled.min.js yükleyin.');
  }
  return a;
}

/* ─── Bayt yardımcıları ───────────────────────────────────────────────────── */

export function u8ToB64(u8) {
  let bin = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < u8.length; i += CHUNK) {
    bin += String.fromCharCode.apply(null, u8.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

export function b64ToU8(b64) {
  const bin = atob(b64);
  const u8 = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
  return u8;
}

export const _b64url = u8 => u8ToB64(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const _b64urlToU8 = s => b64ToU8(s.replace(/-/g, '+').replace(/_/g, '/'));

export function concatU8(...arrs) {
  let n = 0; for (const a of arrs) n += a.length;
  const out = new Uint8Array(n);
  let o = 0; for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

/** SHA-256 hex özeti — paket bütünlük kanıtı. */
export async function nvSha256Hex(u8) {
  const d = new Uint8Array(await _crypto.subtle.digest('SHA-256', u8));
  return [...d].map(x => x.toString(16).padStart(2, '0')).join('');
}

/* ─── Kaotik katman (xorshift128+ permütasyon + XOR) ──────────────────────────
 * Python/WASM tarafıyla bit-bit aynı olmalıdır. */

export function xorshift128plus(state) {
  let s1 = state[0], s0 = state[1];
  state[0] = s0;
  s1 ^= s1 << 23;
  state[1] = s1 ^ s0 ^ (s1 >>> 17) ^ (s0 >>> 26);
  return (state[1] + s0) >>> 0;
}

export function seedPrng(chaosSeed) {
  const s = chaosSeed.slice(0, 16);
  const dv = new DataView(s.buffer, s.byteOffset, 16);
  const u0 = dv.getUint32(0, true);
  const u1 = dv.getUint32(4, true);
  const u2 = dv.getUint32(8, true);
  const u3 = dv.getUint32(12, true);
  return [
    (u0 + Math.imul(u2, 0x9E3779B9)) >>> 0,
    (u1 + Math.imul(u3, 0x6A09E667)) >>> 0
  ];
}

/** ESKİ (bozuk) JS seed — v15 öncesi dosyaları okumak için; yazmada KULLANILMAZ. */
export function seedPrngLegacy(chaosSeed) {
  const s = chaosSeed.slice(0, 16);
  const dv = new DataView(s.buffer, s.byteOffset, 16);
  return [
    (dv.getUint32(0, true) + dv.getUint32(8, true) * 0x9E3779B9) >>> 0,
    (dv.getUint32(4, true) + dv.getUint32(12, true) * 0x6A09E667) >>> 0
  ];
}

export function chaosScrambleJS(data, chaosSeed) {
  const st = seedPrng(chaosSeed);
  const n = data.length;
  for (let i = n - 1; i > 0; i--) {
    const j = xorshift128plus(st) % (i + 1);
    const t = data[i]; data[i] = data[j]; data[j] = t;
  }
  for (let i = 0; i < n; i++) {
    data[i] ^= xorshift128plus(st) & 0xFF;
  }
}

export function chaosUnscrambleJS(data, chaosSeed) {
  const st = seedPrng(chaosSeed);
  const n = data.length;
  const js = new Uint32Array(n);
  for (let i = n - 1; i > 0; i--) {
    js[i] = xorshift128plus(st) % (i + 1);
  }
  for (let i = 0; i < n; i++) {
    data[i] ^= xorshift128plus(st) & 0xFF;
  }
  for (let i = 1; i < n; i++) {
    const j = js[i];
    const t = data[i]; data[i] = data[j]; data[j] = t;
  }
}

/** chaosUnscrambleJS'in eski-bozuk-seed hâli (salt-okuma varyantı). */
export function chaosUnscrambleLegacyJS(data, chaosSeed) {
  const st = seedPrngLegacy(chaosSeed);
  const n = data.length;
  const js = new Uint32Array(n);
  for (let i = n - 1; i > 0; i--) {
    js[i] = xorshift128plus(st) % (i + 1);
  }
  for (let i = 0; i < n; i++) {
    data[i] ^= xorshift128plus(st) & 0xFF;
  }
  for (let i = 1; i < n; i++) {
    const j = js[i];
    const t = data[i]; data[i] = data[j]; data[j] = t;
  }
}

/** Aktif karıştırıcı — enjekte edilmiş WASM varsa o, yoksa JS referansı. */
export function chaosScramble(data, chaosSeed) {
  if (_chaosScrambleImpl) { _chaosScrambleImpl(data, chaosSeed); return; }
  chaosScrambleJS(data, chaosSeed);
}
export function chaosUnscramble(data, chaosSeed) {
  if (_chaosUnscrambleImpl) { _chaosUnscrambleImpl(data, chaosSeed); return; }
  chaosUnscrambleJS(data, chaosSeed);
}

/* ─── Temel KDF'ler ───────────────────────────────────────────────────────── */

/** Argon2id(parola+pepper, salt) → {aesKey:16B, chaosSeed:16B} (v1 düzeni). */
export async function deriveKeys(password, pepper, salt) {
  const res = await argon2Impl().hash({
    pass: password + pepper,
    salt,
    time: ARGON_TIME,
    mem: ARGON_MEM,
    hashLen: ARGON_HASHLEN,
    parallelism: ARGON_PARALLELISM,
    type: argon2Impl().ArgonType.Argon2id
  });
  const h = res.hash instanceof Uint8Array ? res.hash : new Uint8Array(res.hash);
  const out = {
    aesKey: h.slice(0, 16),
    chaosSeed: h.slice(16, 32)
  };
  h.fill(0); // ham Argon2 çıktısının tamamı RAM'de kalmasın
  return out;
}

/** Argon2id → ham 32B KEK (v2 zarfı + token yuvası). */
export async function deriveKekRaw(password, pepper, salt) {
  const res = await argon2Impl().hash({
    pass: password + pepper, salt,
    time: ARGON_TIME, mem: ARGON_MEM, hashLen: ARGON_HASHLEN,
    parallelism: ARGON_PARALLELISM, type: argon2Impl().ArgonType.Argon2id
  });
  const h = res.hash instanceof Uint8Array ? res.hash : new Uint8Array(res.hash);
  return h.slice(0, 32);
}

/** PBKDF2-SHA256 → 32B KEK (V3'te Argon2 yerine standart KDF). */
export async function deriveKekStd(password, pepper, salt) {
  const base = await _crypto.subtle.importKey(
    'raw', _te.encode(password + pepper), 'PBKDF2', false, ['deriveBits']);
  const bits = await _crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: V3_PBKDF2_ITER }, base, 256);
  return new Uint8Array(bits);
}

export async function hkdfDerive(ikm, info, len) {
  const k = await _crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await _crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: _te.encode(info) },
    k, len * 8);
  return new Uint8Array(bits);
}

export async function aesGcmRaw(keyBytes, nonce, data, doEncrypt) {
  const k = await _crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
  return new Uint8Array(await _crypto.subtle[doEncrypt ? 'encrypt' : 'decrypt'](
    { name: 'AES-GCM', iv: nonce }, k, data));
}

/* ─── FORMAT V1 — HKNEVC01 ─────────────────────────────────────────────────── */

export function hasMagicBytes(b) {
  return !!b && b.length > HEADER_LEN &&
    b[0] === 0x48 && b[1] === 0x4b && b[2] === 0x4e && b[3] === 0x45 &&
    b[4] === 0x56 && b[5] === 0x43 && b[6] === 0x30 && b[7] === 0x31;
}

/** Tam HKNEVC şifreleme hattı: kaos katmanı + AES-128-GCM + başlık. */
export async function encryptBytes(plainBytes, password, pepper) {
  const salt = _crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const { aesKey, chaosSeed } = await deriveKeys(password, pepper, salt);

  const data = plainBytes.slice();
  chaosScramble(data, chaosSeed);

  const key = await _crypto.subtle.importKey('raw', aesKey, 'AES-GCM', false, ['encrypt', 'decrypt']);
  const nonce = _crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  const ctBuf = await _crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, data);
  const ct = new Uint8Array(ctBuf);

  const out = new Uint8Array(HEADER_LEN + ct.length);
  out.set(MAGIC, 0);
  out.set(salt, 8);
  out.set(nonce, 24);
  out.set(ct, HEADER_LEN);
  aesKey.fill(0);
  data.fill(0);
  return out;
}

/** .hknevc dosyasını çözer: başlık → Argon2 → AES-GCM → kaos geri alma. */
export async function decryptBytes(fileBytes, password, pepper) {
  if (fileBytes.length < HEADER_LEN + GCM_TAG_LEN) {
    throw new Error('Dosya çok kısa; geçerli bir .hknevc değil.');
  }
  for (let i = 0; i < 8; i++) {
    if (fileBytes[i] !== MAGIC[i]) throw new Error('Geçersiz dosya başlığı (HKNEVC01 bekleniyor).');
  }
  const salt = fileBytes.slice(8, 24);
  const nonce = fileBytes.slice(24, 36);
  const ct = fileBytes.slice(HEADER_LEN);

  const { aesKey, chaosSeed } = await deriveKeys(password, pepper, salt);
  const key = await _crypto.subtle.importKey('raw', aesKey, 'AES-GCM', false, ['encrypt', 'decrypt']);

  let plain;
  try {
    plain = new Uint8Array(await _crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, key, ct));
  } catch {
    throw new Error('Şifre çözme başarısız: parola/pepper yanlış veya dosya bozuk.');
  } finally {
    aesKey.fill(0);
  }
  try {
    chaosUnscramble(plain, chaosSeed);
    return plain;
  } finally {
    chaosSeed.fill(0);
  }
}

/** Yalnızca AES katmanını çözer (kaos katmanı uygulanmaz) — dayanıklı açıcı ara adımı. */
/** Yalnızca AES katmanını çözer — dönen `chaosSeed` gizli malzemedir;
 *  çağıran varyant denemeleri bitince `.fill(0)` ile siler (contentVariants
 *  tüketicileri otomatik yapar). */
export async function aesDecryptOnly(fileBytes, password, pepper) {
  const salt = fileBytes.slice(8, 24);
  const nonce = fileBytes.slice(24, 36);
  const ct = fileBytes.slice(HEADER_LEN);
  const { aesKey, chaosSeed } = await deriveKeys(password, pepper, salt);
  const key = await _crypto.subtle.importKey('raw', aesKey, 'AES-GCM', false, ['encrypt', 'decrypt']);
  let bytes;
  try {
    bytes = new Uint8Array(await _crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, key, ct));
  } finally {
    aesKey.fill(0);
  }
  return { bytes, chaosSeed };
}

export async function tryInflateBytes(b) {
  try {
    const ds = new DecompressionStream('deflate');
    const buf = await new Response(new Blob([b]).stream().pipeThrough(ds)).arrayBuffer();
    return new Uint8Array(buf);
  } catch { return null; }
}

/**
 * Dayanıklı açıcı: farklı/bozuk sürümlerin yazmış olabileceği tüm varyantları
 * dener (0..4 kaos seviyesi × eski-JS seed × deflate × iç-içe .hknevc).
 * accept(b) → geçerli içerikse truthy, değilse null.
 */
/* ─── Ortak içerik varyant çözümleyici ─────────────────────────────────────
 * v1 açıcı (openFileVariants) ve v2/v4 açıcılar (decryptVaultFile /
 * openBytesAny / openV2DataBytes) aynı aday hattını kullanır: kaos geri alma
 * turları [1,0,2,3,4] (yaygın tur önce), eski JS-fallback turları, ardından
 * her adayın deflate-genişletilmiş hâli. */

export function* contentVariantBase(raw, chaosSeed) {
  for (const k of [1, 0, 2, 3, 4]) {
    const c = raw.slice();
    for (let i = 0; i < k; i++) chaosUnscramble(c, chaosSeed);
    yield { b: c, label: k === 0 ? 'kaossuz' : `kaos×${k}` };
  }
  for (let k = 1; k <= 4; k++) {
    const c = raw.slice();
    for (let i = 0; i < k; i++) chaosUnscrambleLegacyJS(c, chaosSeed);
    yield { b: c, label: `eskiJS-kaos×${k}` };
  }
}

export async function* contentVariants(raw, chaosSeed) {
  const base = [...contentVariantBase(raw, chaosSeed)];
  for (const c of base) yield c;
  for (const { b, label } of base) {
    const inf = await tryInflateBytes(b);
    if (inf) yield { b: inf, label: `${label}+deflate` };
  }
}

export async function openFileVariants(fileBytes, password, pepper, accept, depth = 0) {
  if (depth > 3) {
    const e = new Error('Dosya bütünlüğü bozulmuş veya anahtar hatalı.');
    e.code = 'CONTENT_VARIANT';
    throw e;
  }
  const { bytes: raw, chaosSeed } = await aesDecryptOnly(fileBytes, password, pepper);

  const cands = [];
  for await (const c of contentVariants(raw, chaosSeed)) cands.push(c);
  chaosSeed.fill(0); // tohum adaylara işlendi — bellekte tutma

  for (const { b, label } of cands) {
    if (hasMagicBytes(b)) {
      const inner = await openFileVariants(b, password, pepper, accept, depth + 1)
        .catch(() => null);
      if (inner !== null) {
        console.log(`[vault] iç-içe dosya çözüldü (derinlik ${depth + 1})`);
        return inner;
      }
      continue;
    }
    const out = accept(b);
    if (out != null) {
      console.log(`[vault] açılan varyant: ${label} (derinlik ${depth})`);
      return out;
    }
  }
  const err = new Error('Dosya bütünlüğü bozulmuş veya anahtar hatalı.');
  err.code = 'CONTENT_VARIANT';
  const hex24 = a => Array.from(a.slice(0, 24)).map(x => x.toString(16).padStart(2, '0')).join(' ');
  const asc24 = a => Array.from(a.slice(0, 24)).map(x => x >= 32 && x < 127 ? String.fromCharCode(x) : '.').join('');
  console.log('[vault] varyantlar başarısız — içerik başlangıcı:');
  for (const { b, label } of cands.slice(0, 5)) {
    console.log(`  ${label}: ${hex24(b)} | ${asc24(b)}`);
  }
  throw err;
}

export function tryParseIndexBytes(b) {
  try { return parseIndexBytes(b); } catch { return null; }
}

/** Dayanıklı indeks açıcı — openFileVariants'ın JSON-accept'li hâli. */
export async function openIndexFile(fileBytes, password, pepper) {
  try {
    return await openFileVariants(fileBytes, password, pepper, tryParseIndexBytes);
  } catch (e) {
    if (e.code === 'CONTENT_VARIANT') e.code = 'INDEX_VARIANT';
    throw e;
  }
}

/* ─── FORMAT V2 — HKNEVC02 (MK + Argon2 KEK) ──────────────────────────────── */

export function hasMagic2Bytes(b) {
  return !!b && b.length > V2_FILE_HEADER_LEN &&
    b[0] === MAGIC2[0] && b[1] === MAGIC2[1] && b[2] === MAGIC2[2] && b[3] === MAGIC2[3] &&
    b[4] === MAGIC2[4] && b[5] === MAGIC2[5] && b[6] === MAGIC2[6] && b[7] === MAGIC2[7];
}

export function hasMagic4Bytes(b) {
  return !!b && b.length > V2_FILE_HEADER_LEN && MAGIC4.every((v, i) => b[i] === v);
}

/** EVC04 veya eski HKNEVC02 — aynı gövde biçimi. */
export function hasV2FamilyBytes(b) { return hasMagic2Bytes(b) || hasMagic4Bytes(b); }

/** 48B türetir: ilk 32B AES-256 anahtarı, son 16B kaos tohumu. */
export async function fileKeyV2(mk, id) { return hkdfDerive(mk, `${V2_INFO_FILE}${id}`, 48); }
export async function indexKeyV2(mk) { return hkdfDerive(mk, V2_INFO_INDEX, 48); }

/** EVC04 veri dosyası yazımı: EVC04 | nonce | AES-256-GCM(kaos'lu düz bayt). */
export async function encryptBytesV2(plainBytes, mk, id) {
  const kd = await fileKeyV2(mk, id);
  const data = plainBytes.slice();
  chaosScramble(data, kd.slice(32, 48));
  const nonce = _crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  const ct = await aesGcmRaw(kd.slice(0, 32), nonce, data, true);
  const out = new Uint8Array(V2_FILE_HEADER_LEN + ct.length);
  out.set(MAGIC4, 0);
  out.set(nonce, 8);
  out.set(ct, V2_FILE_HEADER_LEN);
  kd.fill(0);
  data.fill(0);
  return out;
}

/** v2/v4 AES katmanını çözer; kaos geri alınmamış bayt + tohum döner. */
export async function aesDecryptV2(fileBytes, mk, id) {
  if (!hasV2FamilyBytes(fileBytes)) throw new Error('EVC04/HKNEVC02 bekleniyor.');
  const nonce = fileBytes.slice(8, 8 + NONCE_LEN);
  const ct = fileBytes.slice(V2_FILE_HEADER_LEN);
  const kd = await fileKeyV2(mk, id);
  let bytes;
  try {
    bytes = await aesGcmRaw(kd.slice(0, 32), nonce, ct, false);
  } catch {
    throw new Error('v2 dosya çözülemedi (anahtar hatalı veya bozuk).');
  } finally {
    const seed = kd.slice(32, 48).slice();
    kd.fill(0);
    bytes = bytes ? { bytes, chaosSeed: seed } : null;
  }
  return bytes;
}

/** v2 index dosyası üretir: KEK ile sarılmış MK + HKDF anahtarlı payload. */
export async function buildIndexV2Bytes(indexJsonBytes, mk, password, pepper) {
  const kekSalt = _crypto.getRandomValues(new Uint8Array(V2_KEK_SALT_LEN));
  const wrapNonce = _crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  const idxNonce = _crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  const kek = await deriveKekRaw(password, pepper, kekSalt);
  let wrapped, ct;
  try {
    wrapped = await aesGcmRaw(kek, wrapNonce, mk, true);
  } finally { kek.fill(0); }
  const kd = await indexKeyV2(mk);
  const payload = indexJsonBytes.slice();
  chaosScramble(payload, kd.slice(32, 48));
  try {
    ct = await aesGcmRaw(kd.slice(0, 32), idxNonce, payload, true);
  } finally { kd.fill(0); payload.fill(0); }
  const out = new Uint8Array(V2_INDEX_HEADER_LEN + ct.length);
  out.set(MAGIC4, 0);
  out.set(kekSalt, 8);
  out.set(wrapNonce, 24);
  out.set(wrapped, 36);
  out.set(idxNonce, 84);
  out.set(ct, V2_INDEX_HEADER_LEN);
  return out;
}

/** v2 index zarfi: {kekSalt, wrapNonce, wrapped, idxNonce, ct} ayrıştırır. */
export function parseIndexV2Envelope(fileBytes) {
  if (!hasV2FamilyBytes(fileBytes) || fileBytes.length < V2_INDEX_HEADER_LEN + GCM_TAG_LEN) {
    throw new Error('Geçersiz v2 indeks zarfı.');
  }
  return {
    kekSalt: fileBytes.slice(8, 24),
    wrapNonce: fileBytes.slice(24, 36),
    wrapped: fileBytes.slice(36, 84),
    idxNonce: fileBytes.slice(84, 96),
    ct: fileBytes.slice(V2_INDEX_HEADER_LEN)
  };
}

/** MK biliniyorken v2 index payload'ını çözer (Argon2 gerektirmez). */
export async function openIndexV2WithMk(fileBytes, mk) {
  const env = parseIndexV2Envelope(fileBytes);
  const kd = await indexKeyV2(mk);
  let scrambled;
  try {
    scrambled = await aesGcmRaw(kd.slice(0, 32), env.idxNonce, env.ct, false);
  } catch {
    kd.fill(0);
    throw new Error('İndeks çözülemedi — kurtarma anahtarı hatalı veya dosya bozuk.');
  }
  chaosUnscramble(scrambled, kd.slice(32, 48));
  kd.fill(0);
  return parseIndexBytes(scrambled);
}

/** Parola+pepper ile v2 index açılımı: KEK → MK çöz → payload çöz. */
export async function unlockIndexV2(fileBytes, password, pepper) {
  const env = parseIndexV2Envelope(fileBytes);
  const kek = await deriveKekRaw(password, pepper, env.kekSalt);
  let mk;
  try {
    mk = await aesGcmRaw(kek, env.wrapNonce, env.wrapped, false);
  } catch {
    throw new Error('Parola/pepper hatalı.');
  } finally { kek.fill(0); }
  const index = await openIndexV2WithMk(fileBytes, mk);
  return { index, mk };
}

/* ─── Token zarfları — index.evc ───────────────────────────────────────────── */

export function hasTokenEnvBytes(b) {
  return !!b && b.length > TOKENV_HDR &&
    TOKENV_MAGIC.every((v, i) => b[i] === v);
}

export async function tokenWrapIndex(idxBytes, token) {
  const salt = _crypto.getRandomValues(new Uint8Array(16));
  const nonce = _crypto.getRandomValues(new Uint8Array(12));
  const kek = await deriveKekRaw(token, '', salt);
  const ct = await aesGcmRaw(kek, nonce, idxBytes, true);
  kek.fill(0);
  const out = new Uint8Array(TOKENV_HDR + ct.length);
  out.set(TOKENV_MAGIC, 0);
  out.set(salt, 8);
  out.set(nonce, 24);
  out.set(ct, TOKENV_HDR);
  return out;
}

export async function tokenUnwrapIndex(envBytes, token) {
  const salt = envBytes.slice(8, 24);
  const nonce = envBytes.slice(24, TOKENV_HDR);
  const ct = envBytes.slice(TOKENV_HDR);
  const kek = await deriveKekRaw(token, '', salt);
  try {
    return await aesGcmRaw(kek, nonce, ct, false);
  } catch {
    const e = new Error('Bu paket farklı bir erişim token\'ına bağlı — paketi ürettiğin token ile giriş yapmalısın.');
    e.badToken = true;
    throw e;
  } finally {
    kek.fill(0);
  }
}

export function hasTokenEnv2Bytes(b) {
  return !!b && b.length > TOKENV2_HDR &&
    TOKENV2_MAGIC.every((v, i) => b[i] === v);
}

export async function tokenWrapIndex2(idxBytes, token, mk) {
  const ek = _crypto.getRandomValues(new Uint8Array(32));
  const salt = _crypto.getRandomValues(new Uint8Array(16));
  const nA = _crypto.getRandomValues(new Uint8Array(12));
  const kekA = await deriveKekRaw(token, '', salt);
  const slotA = await aesGcmRaw(kekA, nA, ek, true);
  kekA.fill(0);
  const kB = await hkdfDerive(mk, 'nv:env:ek', 32);
  const nB = _crypto.getRandomValues(new Uint8Array(12));
  const slotB = await aesGcmRaw(kB, nB, ek, true);
  kB.fill(0);
  const nC = _crypto.getRandomValues(new Uint8Array(12));
  const ct = await aesGcmRaw(ek, nC, idxBytes, true);
  ek.fill(0);
  const out = new Uint8Array(TOKENV2_HDR + ct.length);
  out.set(TOKENV2_MAGIC, 0); out.set(salt, 8); out.set(nA, 24); out.set(slotA, 36);
  out.set(nB, 84); out.set(slotB, 96); out.set(nC, 144); out.set(ct, TOKENV2_HDR);
  return out;
}

async function _unwrap2Payload(env, ek) {
  const nC = env.slice(144, 156), ct = env.slice(156);
  try { return await aesGcmRaw(ek, nC, ct, false); }
  catch { throw new Error('Zarf çözülemedi — dosya bozuk.'); }
  finally { ek.fill(0); }
}

/** NVTOK002 — token yuvasıyla aç. */
export async function tokenUnwrapIndex2Token(env, token) {
  const kekA = await deriveKekRaw(token, '', env.slice(8, 24));
  let ek;
  try { ek = await aesGcmRaw(kekA, env.slice(24, 36), env.slice(36, 84), false); }
  catch {
    const e = new Error('Bu paket farklı bir erişim token\'ına bağlı — paketi ürettiğin token ile giriş yapmalısın.');
    e.badToken = true; throw e;
  }
  finally { kekA.fill(0); }
  return _unwrap2Payload(env, ek);
}

/** NVTOK002 — MK yuvasıyla aç (kurtarma anahtarı → mk). Token gerekmez. */
export async function tokenUnwrapIndex2Mk(env, mk) {
  const kB = await hkdfDerive(mk, 'nv:env:ek', 32);
  let ek;
  try { ek = await aesGcmRaw(kB, env.slice(84, 96), env.slice(96, 144), false); }
  catch { throw new Error('Kurtarma anahtarı zarfı açamadı — anahtar hatalı veya paket bozuk.'); }
  finally { kB.fill(0); }
  return _unwrap2Payload(env, ek);
}

/** index.evc baytları token zarfındaysa açar, değilse olduğu gibi döner. */
export async function maybeTokenUnwrap(idxBytes, token, mk) {
  if (hasTokenEnv2Bytes(idxBytes)) {
    return mk ? tokenUnwrapIndex2Mk(idxBytes, mk) : tokenUnwrapIndex2Token(idxBytes, token);
  }
  return hasTokenEnvBytes(idxBytes) ? tokenUnwrapIndex(idxBytes, token) : idxBytes;
}

/* ─── FORMAT V3 — HKNEVC03 (PBKDF2 standart katman) ───────────────────────── */

export function hasMagic3Bytes(b) {
  return !!b && b.length > V2_FILE_HEADER_LEN &&
    MAGIC3.every((v, i) => b[i] === v);
}

/** V3 dosya anahtarı: 32B (kaos tohumu yok — permütasyon katmanı üyelikte). */
export async function fileKeyV3(mk, id) { return hkdfDerive(mk, `${V3_INFO_FILE}${id}`, 32); }
export async function indexKeyV3(mk) { return hkdfDerive(mk, V3_INFO_INDEX, 32); }

/** V3 veri dosyası yazımı: HKNEVC03 | nonce | AES-256-GCM(düz bayt). */
export async function encryptBytesV3(plainBytes, mk, id) {
  const kd = await fileKeyV3(mk, id);
  const nonce = _crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  const ct = await aesGcmRaw(kd, nonce, plainBytes, true);
  const out = new Uint8Array(V2_FILE_HEADER_LEN + ct.length);
  out.set(MAGIC3, 0);
  out.set(nonce, 8);
  out.set(ct, V2_FILE_HEADER_LEN);
  kd.fill(0);
  return out;
}

/** V3 veri dosyası çözümü: AES-256-GCM, kaos geri alma yok. */
export async function decryptBytesV3(fileBytes, mk, id) {
  if (!hasMagic3Bytes(fileBytes)) throw new Error('HKNEVC03 bekleniyor.');
  const nonce = fileBytes.slice(8, 8 + NONCE_LEN);
  const ct = fileBytes.slice(V2_FILE_HEADER_LEN);
  const kd = await fileKeyV3(mk, id);
  try {
    return await aesGcmRaw(kd, nonce, ct, false);
  } catch {
    throw new Error('v3 dosya çözülemedi (anahtar hatalı veya bozuk).');
  } finally {
    kd.fill(0);
  }
}

/** V3 index üretimi: PBKDF2 KEK ile sarılmış MK + HKDF anahtarlı payload. */
export async function buildIndexV3Bytes(indexJsonBytes, mk, password, pepper) {
  const kekSalt = _crypto.getRandomValues(new Uint8Array(V2_KEK_SALT_LEN));
  const wrapNonce = _crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  const idxNonce = _crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  const kek = await deriveKekStd(password, pepper, kekSalt);
  let wrapped, ct;
  try {
    wrapped = await aesGcmRaw(kek, wrapNonce, mk, true);
  } finally { kek.fill(0); }
  const kd = await indexKeyV3(mk);
  try {
    ct = await aesGcmRaw(kd, idxNonce, indexJsonBytes, true);
  } finally { kd.fill(0); }
  const out = new Uint8Array(V2_INDEX_HEADER_LEN + ct.length);
  out.set(MAGIC3, 0);
  out.set(kekSalt, 8);
  out.set(wrapNonce, 24);
  out.set(wrapped, 36);
  out.set(idxNonce, 84);
  out.set(ct, V2_INDEX_HEADER_LEN);
  return out;
}

export function parseIndexV3Envelope(fileBytes) {
  if (!hasMagic3Bytes(fileBytes) || fileBytes.length < V2_INDEX_HEADER_LEN + GCM_TAG_LEN) {
    throw new Error('Geçersiz v3 indeks zarfı.');
  }
  return {
    kekSalt: fileBytes.slice(8, 24),
    wrapNonce: fileBytes.slice(24, 36),
    wrapped: fileBytes.slice(36, 84),
    idxNonce: fileBytes.slice(84, 96),
    ct: fileBytes.slice(V2_INDEX_HEADER_LEN)
  };
}

/** MK biliniyorken V3 index payload'ını çözer (KDF gerektirmez). */
export async function openIndexV3WithMk(fileBytes, mk) {
  const env = parseIndexV3Envelope(fileBytes);
  const kd = await indexKeyV3(mk);
  try {
    const plain = await aesGcmRaw(kd, env.idxNonce, env.ct, false);
    return parseIndexBytes(plain);
  } finally { kd.fill(0); }
}

/** Parola+pepper ile V3 index açılımı: PBKDF2 KEK → MK çöz → payload çöz. */
export async function unlockIndexV3(fileBytes, password, pepper) {
  const env = parseIndexV3Envelope(fileBytes);
  const kek = await deriveKekStd(password, pepper, env.kekSalt);
  let mk;
  try {
    mk = await aesGcmRaw(kek, env.wrapNonce, env.wrapped, false);
  } catch {
    throw new Error('Parola/pepper hatalı.');
  } finally { kek.fill(0); }
  const index = await openIndexV3WithMk(fileBytes, mk);
  return { index, mk };
}

/** V2/V3/V4 index sihri mi? */
export function hasIdxMagicBytes(b) { return hasMagic4Bytes(b) || hasMagic2Bytes(b) || hasMagic3Bytes(b); }

/** MK ile index aç — V2/V3 otomatik. */
export async function openIndexAnyWithMk(fileBytes, mk) {
  return hasMagic3Bytes(fileBytes)
    ? openIndexV3WithMk(fileBytes, mk)
    : openIndexV2WithMk(fileBytes, mk);
}

/** Parola+pepper ile index aç — V2/V3 otomatik, {index, mk} döner. */
export async function unlockIndexAny(fileBytes, password, pepper) {
  return hasMagic3Bytes(fileBytes)
    ? unlockIndexV3(fileBytes, password, pepper)
    : unlockIndexV2(fileBytes, password, pepper);
}

/* ── Kurtarma anahtarı: MK'nin base32 gösterimi ───────────────────────────── */
const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function mkToRecovery(mk) {
  let bits = 0, val = 0, out = '';
  for (const b of mk) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) out += B32_ALPHABET[(val >>> (bits - 5)) & 31], bits -= 5;
  }
  if (bits) out += B32_ALPHABET[(val << (5 - bits)) & 31];
  return out.replace(/(.{4})(?=.)/g, '$1-');
}
export function recoveryToMk(str) {
  const clean = (str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  const out = []; let bits = 0, val = 0;
  for (const c of clean) {
    val = (val << 5) | B32_ALPHABET.indexOf(c); bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 0xFF); bits -= 8; }
  }
  const mk = new Uint8Array(out);
  if (mk.length !== 32) throw new Error('Kurtarma anahtarı 32 bayta çözülemedi.');
  return mk;
}

/* ─── P-256 eğri matematiği (NVL kimlik türetimi) ─────────────────────────── */

const _m = (a, m) => ((a % m) + m) % m;
function _modInv(a, m) {
  let b = m - 2n, r = 1n, x = _m(a, m);
  while (b) { if (b & 1n) r = _m(r * x, m); x = _m(x * x, m); b >>= 1n; }
  return r;
}
/* NOT: ecAdd/ecMul yalnızca nvlDeriveTokenIdentity'deki deterministik
 * skaler→genel-nokta türevi içindir (WebCrypto'nun bu işlemi yoktur —
 * JWK içe aktarımı x,y ister). Aktif ECDH anahtar değişimi ve imzalama
 * tamamen WebCrypto'dadır; bu fonksiyonlar başka yoldan çağrılmamalıdır.
 * Çağrı yerinde skaler körleme uygulanır (zamanlama yan kanalı). */
export function ecAdd(P, Q) {
  if (!P) return Q; if (!Q) return P;
  const p = P256_P;
  if (P[0] === Q[0]) {
    if (_m(P[1] + Q[1], p) === 0n) return null;
    const l = _m((3n * P[0] * P[0] - 3n) * _modInv(2n * P[1], p), p); // a = -3
    const x = _m(l * l - 2n * P[0], p);
    return [x, _m(l * (P[0] - x) - P[1], p)];
  }
  const l = _m((Q[1] - P[1]) * _modInv(Q[0] - P[0], p), p);
  const x = _m(l * l - P[0] - Q[0], p);
  return [x, _m(l * (P[0] - x) - P[1], p)];
}
export function ecMul(k, P) {
  let R = null, Q = P;
  while (k) { if (k & 1n) R = ecAdd(R, Q); Q = ecAdd(Q, Q); k >>= 1n; }
  return R;
}
function _u8ToBig(b) {
  let h = '0x';
  for (const x of b) h += x.toString(16).padStart(2, '0');
  return BigInt(h);
}
function _bigToU8(n) {
  const h = n.toString(16).padStart(64, '0');
  const o = new Uint8Array(32);
  for (let i = 0; i < 32; i++) o[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return o;
}

/* ─── Token-kökü kimlik türevleri ────────────────────────────────────────── */

/** NVL ECDH kimliği: HKDF(token) → P-256 skaleri. Her cihazda aynı çift. */
export async function nvlDeriveTokenIdentity(token) {
  const ikm = new Uint8Array(await hkdfDerive(_te.encode('NVN2|' + token), 'nv-nvl-identity-v2', 32));
  const d = (_u8ToBig(ikm) % (P256_N - 1n)) + 1n;
  /* Skaler körleme: (d + r·N)·G = d·G — ecMul sabit zamanlı olmadığından
   * çalışma süresinin d'nin bitlerine sızmasını rastgele r ile kırarız.
   * WebCrypto'nun skaler→genel-nokta türevi API'si olmadığından bu tek
   * elle-yazılmış eğri çağrısıdır; ECDH/imza işlemleri WebCrypto'dadır. */
  const r = _u8ToBig(_crypto.getRandomValues(new Uint8Array(16)));
  const [x, y] = ecMul(d + r * P256_N, [P256_GX, P256_GY]);
  ikm.fill(0);
  return {
    kty: 'EC', crv: 'P-256',
    x: _b64url(_bigToU8(x)), y: _b64url(_bigToU8(y)), d: _b64url(_bigToU8(d))
  };
}

/** Rehber anahtarı (v2): HKDF(token) — girişte parola gerekmeden çözülür. */
export async function contactsDeriveTokenKey(token) {
  return hkdfDerive(_te.encode(token), 'nv-book:contacts:v2', 32);
}

/** API'ye gönderilecek kimlik: ham token yerine SHA-256 özeti. */
export async function tokHash(token) {
  const b = await _crypto.subtle.digest('SHA-256', _te.encode(token));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}

/** JWK'nın yalnızca açık parçası. */
export const jwkPub = j => ({ kty: j.kty, crv: j.crv, x: j.x, y: j.y });

/* ─── NVL transfer paketi (NVTRF1/2/3) + anahtar sarmalama ────────────────── */

/* ── Hibrit PQ E2E katmanı: ECDH P-256 + ML-KEM-768 (NIST FIPS 203) ───
 * ML-KEM çifti ECDH özel skaleri 'd'den HKDF ile deterministik türetilir —
 * kimlik kökü aynı kalır, ikinci bir sır tutulmaz ve unwrap çağrıları
 * ek parametre gerektirmez. Zarf: kex='ECDH-P256+ML-KEM-768-v2' + kct
 * (alıcı KEM ct) + skct (gönderen kopya KEM ct). pq.ek'siz kayıtlara
 * klasik v1 ECDH zarfı yazılır — tam geriye uyum. */
export const PQ_KEX = 'ECDH-P256+ML-KEM-768-v2';
const PQ_INFO_R = 'NooVault-Hybrid-PQ-v2';   /* alıcı zarfı */
const PQ_INFO_S = 'NooVault-Hybrid-PQ-v2-S'; /* gönderen arşiv kopyası */
const MLKEM_URL = './vendor/mlkem/ml-kem.mjs';

let _mlkemMod = null;
/** @noble/post-quantum ml_kem768 — tembel yüklenir (tek sefer ~10 KB). */
export async function nvMlkem() {
  if (!_mlkemMod) _mlkemMod = import(MLKEM_URL).then(m => m.ml_kem768);
  return _mlkemMod;
}

/** Kimlik 'd' skalerinden deterministik ML-KEM-768 çifti (1184B ek / 2400B dk). */
export async function nvlMlkemFromD(dBytes) {
  const kem = await nvMlkem();
  const seed = await hkdfDerive(dBytes, 'nv-mlkem-seed-v1', 64);
  try { return kem.keygen(seed); } finally { seed.fill(0); }
}

/** Kayıt/lookup için public_key gövdesi — pq.ek eklenir, modül yoksa v1 döner. */
export async function pubWithPq(jwk) {
  const pub = jwkPub(jwk);
  try {
    if (jwk.d) {
      const kp = await nvlMlkemFromD(_b64urlToU8(jwk.d));
      pub.pq = { kem: 'ML-KEM-768', ek: u8ToB64(kp.publicKey) };
      kp.secretKey.fill(0);
    }
  } catch { }
  return pub;
}

/** eph çiftiyle pubJwk'e sarma IKM'si üretir: pq.ek varsa
 *  ML-KEM-768 kapsülleme → 64B ikm + kct; yoksa 32B ECDH ikm. */
async function _nvWrapIkm(eph, pubJwk) {
  const pub = await _crypto.subtle.importKey(
    'jwk', jwkPub(pubJwk), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const bits = new Uint8Array(await _crypto.subtle.deriveBits(
    { name: 'ECDH', public: pub }, eph.privateKey, 256));
  const ek = pubJwk.pq && pubJwk.pq.ek;
  if (ek) {
    try {
      const kem = await nvMlkem();
      const r = kem.encapsulate(b64ToU8(ek));
      const ikm = new Uint8Array(64);
      ikm.set(bits, 0); ikm.set(r.sharedSecret, 32);
      bits.fill(0); r.sharedSecret.fill(0);
      return { ikm, kct: r.cipherText };
    } catch { /* KEM modülü yüklenemezse klasik zarf yazılır */ }
  }
  return { ikm: bits, kct: null };
}

/** Alıcı/gönderen tarafı: epk + (varsa) kct ile sarma IKM'sini yeniden üretir. */
async function _nvUnwrapIkm(privJwk, epkJwk, kctB64) {
  const priv = await _crypto.subtle.importKey(
    'jwk', privJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const epk = await _crypto.subtle.importKey(
    'jwk', epkJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const bits = new Uint8Array(await _crypto.subtle.deriveBits(
    { name: 'ECDH', public: epk }, priv, 256));
  if (!kctB64) return bits;
  const kem = await nvMlkem();
  const kp = await nvlMlkemFromD(_b64urlToU8(privJwk.d));
  try {
    const ss = kem.decapsulate(b64ToU8(kctB64), kp.secretKey);
    const ikm = new Uint8Array(64);
    ikm.set(bits, 0); ikm.set(ss, 32);
    bits.fill(0); ss.fill(0);
    return ikm;
  } finally { kp.secretKey.fill(0); }
}

/** Geçici ECDH çiftiyle dosya anahtarını alıcının açık anahtarına sarar. */
export async function nvlWrapKey(recipientPubJwk, fileKeyBytes, note, senderPubJwk, fileName) {
  const eph = await _crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const rw = await _nvWrapIkm(eph, recipientPubJwk);
  const wrapKey = await hkdfDerive(rw.ikm, rw.kct ? PQ_INFO_R : 'nv-trf-wrap-v1', 32);
  rw.ikm.fill(0);
  const iv = _crypto.getRandomValues(new Uint8Array(12));
  const ct = await aesGcmRaw(wrapKey, iv, fileKeyBytes, true);
  const env = {
    v: (note || fileName) ? 2 : 1,
    epk: null,
    iv: u8ToB64(iv), ct: u8ToB64(ct)
  };
  if (rw.kct) { env.kex = PQ_KEX; env.kct = u8ToB64(rw.kct); }
  if (note) {
    const niv = _crypto.getRandomValues(new Uint8Array(12));
    env.niv = u8ToB64(niv);
    env.nct = u8ToB64(await aesGcmRaw(wrapKey, niv, _te.encode(note), true));
  }
  if (senderPubJwk && (note || fileName)) {
    const sw = await _nvWrapIkm(eph, senderPubJwk);
    const swk = await hkdfDerive(sw.ikm, sw.kct ? PQ_INFO_S : 'nv-trf-wrap-s1', 32);
    sw.ikm.fill(0);
    if (sw.kct) env.skct = u8ToB64(sw.kct);
    const sniv = _crypto.getRandomValues(new Uint8Array(12));
    env.sniv = u8ToB64(sniv);
    env.snct = u8ToB64(await aesGcmRaw(swk, sniv,
      _te.encode(JSON.stringify({ d: note || '', n: fileName || '' })), true));
    swk.fill(0);
  }
  wrapKey.fill(0);
  const epk = await _crypto.subtle.exportKey('jwk', eph.publicKey);
  env.epk = { kty: epk.kty, crv: epk.crv, x: epk.x, y: epk.y };
  return JSON.stringify(env);
}

/** Zarf içindeki şifreli metayı çözer — {d: açıklama, n: dosya adı}. */
export async function nvlUnwrapMeta(wrappedJson, privJwk, self) {
  const w = typeof wrappedJson === 'string' ? JSON.parse(wrappedJson) : wrappedJson;
  const ctF = self ? w.snct : w.nct, ivF = self ? w.sniv : w.niv;
  if (!w || !ctF) return { d: '', n: '' };
  const pq = w.kex === PQ_KEX;
  const ikm = await _nvUnwrapIkm(privJwk, w.epk, pq ? (self ? w.skct : w.kct) : null);
  const info = pq ? (self ? PQ_INFO_S : PQ_INFO_R) : (self ? 'nv-trf-wrap-s1' : 'nv-trf-wrap-v1');
  const wrapKey = await hkdfDerive(ikm, info, 32);
  ikm.fill(0);
  try {
    const nb = await aesGcmRaw(wrapKey, b64ToU8(ivF), b64ToU8(ctF), false);
    const txt = _td.decode(nb);
    if (self && txt.startsWith('{')) {
      try { const o = JSON.parse(txt); return { d: o.d || '', n: o.n || '' }; } catch { }
    }
    return { d: txt, n: '' };
  } finally { wrapKey.fill(0); }
}

/** Görüntüleme için yalnızca açıklama metni. */
export async function nvlUnwrapNote(wrappedJson, privJwk, self) {
  return (await nvlUnwrapMeta(wrappedJson, privJwk, self)).d;
}

/** Alıcı tarafı: kendi özel JWK'iyle sarmalı dosya anahtarını çözer. */
export async function nvlUnwrapKey(wrappedJson, privJwk) {
  const w = typeof wrappedJson === 'string' ? JSON.parse(wrappedJson) : wrappedJson;
  const pq = w.kex === PQ_KEX && !!w.kct;
  const ikm = await _nvUnwrapIkm(privJwk, w.epk, pq ? w.kct : null);
  const wrapKey = await hkdfDerive(ikm, pq ? PQ_INFO_R : 'nv-trf-wrap-v1', 32);
  ikm.fill(0);
  try {
    return await aesGcmRaw(wrapKey, b64ToU8(w.iv), b64ToU8(w.ct), false); // 32B dosya anahtarı
  } finally {
    wrapKey.fill(0); // başarısızlıkta da sarıcı anahtar RAM'de kalmasın
  }
}

/**
 * NVTRF paketi: MAGIC(7) | iv(12) | AES-256-GCM(header + dosya)
 * header: u32le ad uzunluğu | ad | u32le mime uzunluğu | mime
 *          [| u32le flags (v3)] | u32le desc uzunluğu | desc (v2+)
 * `fileKey` parametresi verilirse çağıranın sorumluluğundadır — fonksiyon
 * onu `.fill(0)` ile sıfırlamaz; çağıran kullanım sonrası siler.
 */
export async function nvlSealFile(fileBytes, name, mime, recipientPubJwk, desc, senderPubJwk, flags = 0, fileKey = null) {
  const fk = fileKey || _crypto.getRandomValues(new Uint8Array(32));
  const blob = await nvlSealWithKey(fileBytes, name, mime, fk, desc, flags);
  const wrapped = await nvlWrapKey(recipientPubJwk, fk, desc, senderPubJwk, name);
  return { blob, wrapped, fileKey: fk }; // fileKey çağıran siler (BYOS işaretçisi için gerekir)
}

/** NVTRF2/NVTRF3 mühürleme — dosya anahtarı dışarıdan verilir. */
export async function nvlSealWithKey(fileBytes, name, mime, fileKey, desc, flags = 0) {
  const nb = _te.encode(name), mb = _te.encode(mime || 'application/octet-stream'),
    db = _te.encode(desc || '');
  const v3 = flags !== 0, fl = v3 ? 4 : 0;
  const pl = new Uint8Array(12 + nb.length + mb.length + fl + db.length + fileBytes.length);
  const dv = new DataView(pl.buffer);
  dv.setUint32(0, nb.length, true); pl.set(nb, 4);
  dv.setUint32(4 + nb.length, mb.length, true); pl.set(mb, 8 + nb.length);
  if (v3) dv.setUint32(8 + nb.length + mb.length, flags >>> 0, true);
  dv.setUint32(8 + nb.length + mb.length + fl, db.length, true); pl.set(db, 12 + nb.length + mb.length + fl);
  pl.set(fileBytes, 12 + nb.length + mb.length + fl + db.length);

  const iv = _crypto.getRandomValues(new Uint8Array(12));
  const ct = await aesGcmRaw(fileKey, iv, pl, true);
  pl.fill(0);
  const mg = v3 ? TRF_MAGIC3 : TRF_MAGIC2;
  const blob = new Uint8Array(mg.length + 12 + ct.length);
  blob.set(mg, 0); blob.set(iv, mg.length); blob.set(ct, mg.length + 12);
  return blob;
}

/** NVTRF1 paketini çözüp {name, mime, bytes, fileKey} döndürür —
 *  dönen fileKey'i çağıran kullanım sonrası `.fill(0)` ile siler. */
export async function nvlOpenBlob(blobBytes, wrappedJson, privJwk) {
  const fileKey = await nvlUnwrapKey(wrappedJson, privJwk);
  try {
    const out = await nvlOpenWithKey(blobBytes, fileKey);
    out.fileKey = fileKey;
    return out;
  } catch (e) { fileKey.fill(0); throw e; }
}

/** NVTRF1/NVTRF2/NVTRF3 açımı — dosya anahtarı dışarıdan verilir. */
export async function nvlOpenWithKey(blobBytes, fileKey) {
  const b = blobBytes instanceof Uint8Array ? blobBytes : new Uint8Array(blobBytes);
  const isV2 = TRF_MAGIC2.every((v, i) => b[i] === v);
  const isV3 = TRF_MAGIC3.every((v, i) => b[i] === v);
  if (b.length < TRF_MAGIC.length + 12 + 16 || (!isV2 && !isV3 && !TRF_MAGIC.every((v, i) => b[i] === v))) {
    throw new Error('Paket biçimi tanınamadı.');
  }
  const iv = b.slice(TRF_MAGIC.length, TRF_MAGIC.length + 12);
  const pl = await aesGcmRaw(fileKey, iv, b.slice(TRF_MAGIC.length + 12), false);
  /* Başlık uzunluk alanları kullanılmadan önce tampon sınırlarına karşı
   * doğrulanır — RangeError değil kontrollü biçim hatası. */
  const bad = () => new Error('NVTRF paketi bozuk (başlık/uzunluk sınırı).');
  const LIM = 1 << 20; // ad/mime/açıklama alanları için üst sınır 1 MiB
  if (pl.length < 8) throw bad();
  const dv = new DataView(pl.buffer, pl.byteOffset);
  const nl = dv.getUint32(0, true);
  if (nl > LIM || pl.length < 8 + nl + 4) throw bad();
  const ml = dv.getUint32(4 + nl, true);
  if (ml > LIM || pl.length < 8 + nl + ml + 4) throw bad();
  const name = _td.decode(pl.slice(4, 4 + nl));
  const mime = _td.decode(pl.slice(8 + nl, 8 + nl + ml));
  let desc = '', flags = 0, off = 8 + nl + ml;
  if (isV3) { if (pl.length < off + 4) throw bad(); flags = dv.getUint32(off, true); off += 4; }
  if (isV2 || isV3) {
    if (pl.length < off + 4) throw bad();
    const dl = dv.getUint32(off, true);
    if (dl > LIM || pl.length < off + 4 + dl) throw bad();
    desc = _td.decode(pl.slice(off + 4, off + 4 + dl));
    off += 4 + dl;
  }
  return { name, mime, desc, flags, viewOnly: !!(flags & 1), bytes: pl.slice(off) };
}

/* ── NVBYOS1 — BYOS işaretçi paketi ──────────────────────────────────────────
 * Gövde kullanıcının kendi S3/R2 bucket'ında durur; host deposuna yalnızca
 * bu küçük mühürlü işaretçi yüklenir. Alıcı aynı dosya anahtarıyla açar,
 * içindeki presigned GET URL'sinden gerçek paketi indirir.
 * Format: "NVBYOS1" | iv(12) | AES-256-GCM(utf8 json {u, k, s}) */
export function nvlIsByosPointer(b) {
  return !!b && b.length > BYOS_MAGIC.length + 12 + GCM_TAG_LEN &&
    BYOS_MAGIC.every((v, i) => b[i] === v);
}
export async function nvlSealByosPointer(pointer, fileKey) {
  const iv = _crypto.getRandomValues(new Uint8Array(12));
  const ct = await aesGcmRaw(fileKey, iv, _te.encode(JSON.stringify(pointer)), true);
  const out = new Uint8Array(BYOS_MAGIC.length + 12 + ct.length);
  out.set(BYOS_MAGIC, 0); out.set(iv, BYOS_MAGIC.length); out.set(ct, BYOS_MAGIC.length + 12);
  return out;
}
/* BYOS indirme korumaları — https-only + özel/loopback reddi + boyut sınırı +
 * SHA-256 sabit-zamanlı doğrulama. `nvlOpenByosPointer` `u`/`s` alanlarını
 * burada doğrular; indirici tarafı da `resolveByosPointer` üzerinden aynı
 * korumalarla çeker. */
export const BYOS_MAX_BYTES = 512 * 1024 * 1024; // 512 MiB tek nesne üst sınırı

export function checkByosUrl(u) {
  let url;
  try { url = new URL(String(u)); } catch { throw new Error('BYOS adresi geçersiz.'); }
  if (url.protocol !== 'https:') throw new Error('BYOS adresi yalnızca https:// olabilir.');
  if (url.username || url.password) throw new Error('BYOS adresi kimlik bilgisi içeremez.');
  const h = url.hostname.toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')
    || h === '[::1]' || h === '::1'
    || /^(127\.|10\.|0\.|169\.254\.|192\.168\.)/.test(h)
    || /^172\.(1[6-9]|2[0-9]|3[01])\./.test(h)) {
    throw new Error('BYOS adresi yerel/özel ağ hedefi olamaz.');
  }
  return url;
}

/** Sabit zamanlı hex karşılaştırma — erken çıkış yok. */
export function ctEqHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

export async function nvlOpenByosPointer(b, fileKey) {
  if (!nvlIsByosPointer(b)) throw new Error('NVBYOS1 işaretçisi bekleniyor.');
  const iv = b.slice(BYOS_MAGIC.length, BYOS_MAGIC.length + 12);
  const js = await aesGcmRaw(fileKey, iv, b.slice(BYOS_MAGIC.length + 12), false);
  const ptr = JSON.parse(_td.decode(js)); // {u: presigned GET url, k: objectKey, s: sha256 hex}
  checkByosUrl(ptr.u);                                   // https + özel-ağ reddi
  if (!/^[0-9a-fA-F]{64}$/.test(String(ptr.s || ''))) {    // sha256 zorunlu
    throw new Error('BYOS işaretçisinde geçerli SHA-256 özeti yok.');
  }
  return ptr;
}

/** Boyut sınırlı + gerçek bayt sayaçlı BYOS indirme (akış üzerinden). */
export async function fetchByosBytes(u) {
  const url = checkByosUrl(u);
  const r = await fetch(url.href);
  if (!r.ok) throw new Error('BYOS paketi indirilemedi: HTTP ' + r.status);
  const cl = Number(r.headers.get('content-length') || 0);
  if (cl > BYOS_MAX_BYTES) throw new Error('BYOS paketi boyut sınırını aşıyor.');
  if (r.body && r.body.getReader) {
    const rd = r.body.getReader();
    const parts = []; let n = 0;
    for (;;) {
      const { done, value } = await rd.read();
      if (done) break;
      n += value.byteLength;
      if (n > BYOS_MAX_BYTES) { try { rd.cancel(); } catch { } throw new Error('BYOS paketi boyut sınırını aşıyor.'); }
      parts.push(value);
    }
    const out = new Uint8Array(n); let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }
  const buf = new Uint8Array(await r.arrayBuffer());
  if (buf.byteLength > BYOS_MAX_BYTES) throw new Error('BYOS paketi boyut sınırını aşıyor.');
  return buf;
}

/** İşaretçi aç + doğrulanmış indir + SHA-256 sabit zamanlı eşleştir.
 *  Eşleşmezse çözümleyiciye asla ulaşmaz. */
export async function resolveByosPointer(blob, fileKey) {
  const ptr = await nvlOpenByosPointer(blob, fileKey);
  const data = await fetchByosBytes(ptr.u);
  const sum = (await nvSha256Hex(data)).toLowerCase();
  if (!ctEqHex(sum, String(ptr.s).toLowerCase())) {
    data.fill(0);
    throw new Error('BYOS bütünlük doğrulaması başarısız (SHA-256 uyuşmuyor).');
  }
  return data;
}

/* ─── Konuk linki anahtar zarfları (NVDP1/NVDP2) ──────────────────────────── */

export async function dropWrapKey(dropKey, pin) {
  const salt = _crypto.getRandomValues(new Uint8Array(12));
  const kek = await deriveKekStd(pin, '', salt);
  const ct = await aesGcmRaw(kek, DROP_ZERO_IV, dropKey, true);
  kek.fill(0);
  const out = new Uint8Array(5 + 12 + ct.length);
  out.set(DROP_MAGIC2); out.set(salt, 5); out.set(ct, 17);
  return out;
}

export async function dropUnwrapKey(b, pin) {
  const isV2 = b.length === DROP_MAGIC2.length + 12 + 48
    && DROP_MAGIC2.every((v, i) => b[i] === v);
  const isV1 = !isV2 && b.length === DROP_MAGIC.length + 16 + 12 + 48
    && DROP_MAGIC.every((v, i) => b[i] === v);
  if (!isV1 && !isV2) throw new Error('Paket anahtarı biçimi tanınamadı.');
  const salt = isV2 ? b.slice(5, 17) : b.slice(5, 21);
  const iv = isV2 ? DROP_ZERO_IV : b.slice(21, 33);
  const ct = isV2 ? b.slice(17) : b.slice(33);
  const kek = await deriveKekStd(pin, '', salt);
  try {
    return await aesGcmRaw(kek, iv, ct, false);
  } catch {
    throw new Error('PIN hatalı — paket anahtarı çözülemedi.');
  } finally { kek.fill(0); }
}

/** Teslim onayı (ack): sha256("NVACK1|" + id + "|" + payloadSha + "|" + fileKey). */
export async function nvAckProof(fileKey, transferId, payloadSha) {
  const m = _te.encode(`NVACK1|${transferId}|${payloadSha}|`);
  const buf = new Uint8Array(m.length + fileKey.length);
  buf.set(m); buf.set(fileKey, m.length);
  return nvSha256Hex(buf);
}

/* ─── Sıkıştırma yardımcıları ─────────────────────────────────────────────── */

export async function gzipCompress(bytes) {
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}
export async function gzipDecompress(bytes) {
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/* ─── İndeks (manifest) serileştirme ──────────────────────────────────────── */

export function newIndex() {
  return { version: '1.0', updated_at: new Date().toISOString(), items: [] };
}

export function parseIndexBytes(plainBytes) {
  const json = _td.decode(plainBytes);
  const obj = JSON.parse(json);
  if (!obj || !Array.isArray(obj.items)) {
    throw new Error('İndeks biçimi geçersiz.');
  }
  return obj;
}

/* ══════════════════════════════════════════════════════════════════════════
 * GENEL API — SDK / Tauri / Worker tüketimi
 * ══════════════════════════════════════════════════════════════════════ */

/**
 * Tekil kasa dosyası mühürler (v1 HKNEVC01 — parola+pepper'a bağlı).
 * @returns {Promise<Uint8Array>} "HKNEVC01" ile başlayan baytlar
 */
export async function encryptVault(plainBytes, password, pepper = '') {
  return encryptBytes(plainBytes, password, pepper);
}

/**
 * Kasa dosyası çözer — dayanıklı varyant tarayıcısı (kaos seviyeleri,
 * eski JS seed, deflate, iç-içe zarf).
 * @param {(b:Uint8Array)=>any} accept geçerlilik ölçütü; verilmezse ham bayt döner
 */
export async function decryptVault(fileBytes, password, pepper = '', accept = null) {
  if (!accept) return decryptBytes(fileBytes, password, pepper);
  return openFileVariants(fileBytes, password, pepper, accept);
}

/**
 * Birleşik açıcı: v3/v2 sihri varsa HKDF yolunu, yoksa v1 varyantlarını dener.
 * @param {{mk?:Uint8Array, password:string, pepper:string}} creds
 */
export async function decryptVaultFile(fileBytes, creds, accept = b => b, id = '') {
  if (hasMagic3Bytes(fileBytes)) {
    if (!creds.mk) throw new Error('v3 dosya için ana anahtar gerekli (oturum yok).');
    const raw = await decryptBytesV3(fileBytes, creds.mk, id);
    const out = accept(raw);
    if (out != null) return out;
    throw new Error('v3 içerik türü algılanamadı.');
  }
  if (hasV2FamilyBytes(fileBytes)) {
    if (!creds.mk) throw new Error('v2 dosya için ana anahtar gerekli (oturum yok).');
    const { bytes: raw, chaosSeed } = await aesDecryptV2(fileBytes, creds.mk, id);
    try {
      for await (const { b } of contentVariants(raw, chaosSeed)) {
        const out = accept(b);
        if (out != null) return out;
      }
    } finally { chaosSeed.fill(0); }
    throw new Error('v2 içerik varyantları uymadı.');
  }
  return openFileVariants(fileBytes, creds.password || '', creds.pepper || '', accept);
}

/**
 * index.evc üretir: tüm katmanlarda EVC04 (Argon2id KEK + AES-256-GCM + kaos).
 * tier/pkgVer parametreleri geriye dönük uyumluluk için kabul edilir, yok sayılır.
 * token verilirse NVTOK002 zarfına sarar.
 */
export async function createVaultIndex(indexObj, { mk, password, pepper = '', token = '' } = {}) {
  const json = _te.encode(JSON.stringify(indexObj));
  const body = await buildIndexV2Bytes(json, mk, password, pepper);
  return token ? tokenWrapIndex2(body, token, mk) : body;
}

/** index.evc açar: token zarfı → V2/V3 zarf → {index, mk}. */
export async function unlockVaultIndex(bytes, { token = '', mk = null, password = '', pepper = '' } = {}) {
  const body = await maybeTokenUnwrap(bytes, token, mk);
  if (mk) {
    const index = await openIndexAnyWithMk(body, mk);
    return { index, mk };
  }
  if (password) return unlockIndexAny(body, password, pepper);
  throw new Error('İndeks açılamadı — mk veya parola+pepper gerekli.');
}

/**
 * Transfer akışı mühürleyici — NVTRF3/NVTRF2 tel formatını üretir.
 * `chunks` verilirse (AsyncIterable<Uint8Array>) giriş parçalı okunur;
 * tel formatı tek GCM bloğu olduğundan çıktı bütündür (alma tarafıyla uyumlu).
 */
export async function createTransferStream({ name, mime = '', desc = '', flags = 0, fileKey = null }, chunks = null) {
  const fk = fileKey || _crypto.getRandomValues(new Uint8Array(32));
  let plain;
  if (chunks && chunks[Symbol.asyncIterator]) {
    const parts = [];
    let n = 0;
    for await (const c of chunks) { parts.push(c); n += c.length; }
    plain = new Uint8Array(n);
    let o = 0; for (const c of parts) { plain.set(c, o); o += c.length; }
  } else {
    plain = chunks instanceof Uint8Array ? chunks : new Uint8Array(0);
  }
  const blob = await nvlSealWithKey(plain, name, mime, fk, desc, flags);
  plain.fill(0);
  return { blob, fileKey: fk, size: blob.length };
}

/**
 * Transfer akışı çözücü — NVTRF1/2/3 + NVBYOS1 işaretçisi.
 * NVBYOS1 ise `{byos:{u,k,s}}` döner; çağıran presigned GET ile gerçek
 * paketi indirip tekrar bu fonksiyona verir.
 * `chunkSize` verilirse `chunks()` asenkron üreteci parçalı düz bayt verir.
 */
export async function decryptTransferStream(blobBytes, fileKey, { chunkSize = 1 << 20 } = {}) {
  const b = blobBytes instanceof Uint8Array ? blobBytes : new Uint8Array(blobBytes);
  if (nvlIsByosPointer(b)) {
    return { byos: await nvlOpenByosPointer(b, fileKey) };
  }
  const out = await nvlOpenWithKey(b, fileKey);
  const bytes = out.bytes;
  return {
    ...out,
    size: bytes.length,
    async *chunks() {
      for (let i = 0; i < bytes.length; i += chunkSize) yield bytes.slice(i, i + chunkSize);
    }
  };
}

/* ── Öz-test: köprü öncesi hızlı doğrulama ───────────────────────────────────
 * Yanlış/bozuk çekirdek yüklendiyse üretim koduna devredilmez. */
export async function selfTest() {
  try {
    const seed = new Uint8Array(16).map((_, i) => i + 1);
    const ref = new Uint8Array(64).map((_, i) => (i * 37 + 11) & 0xFF);
    const a = ref.slice(), b = ref.slice();
    chaosScramble(a, seed);
    if (a.every((v, i) => v === ref[i])) return false;
    chaosUnscramble(a, seed);
    if (!a.every((v, i) => v === ref[i])) return false;
    chaosUnscrambleJS(b, seed); chaosScrambleJS(b, seed);
    if (!b.every((v, i) => v === ref[i])) return false;

    const k = _crypto.getRandomValues(new Uint8Array(32));
    const iv = _crypto.getRandomValues(new Uint8Array(12));
    const msg = _te.encode('noovault-selftest-ĞŞÇ');
    const ct = await aesGcmRaw(k, iv, msg, true);
    const pt = await aesGcmRaw(k, iv, ct, false);
    if (!_td.decode(pt).endsWith('ĞŞÇ')) return false;

    const hk = await hkdfDerive(k, 'selftest', 16);
    if (hk.length !== 16) return false;
    const kk = await deriveKekStd('p', 'q', seed);
    if (kk.length !== 32) return false;

    const sealed = await nvlSealWithKey(msg, 't.txt', 'text/plain', k, 'd', 1);
    const open = await nvlOpenWithKey(sealed, k);
    if (open.name !== 't.txt' || !open.viewOnly || _td.decode(open.bytes) !== _td.decode(msg)) return false;

    const mk = _crypto.getRandomValues(new Uint8Array(32));
    const idx = await buildIndexV3Bytes(_te.encode('{"version":"1.0","items":[]}'), mk, 'p', 'q');
    const { index } = await unlockIndexV3(idx, 'p', 'q');
    if (!Array.isArray(index.items)) return false;

    // EVC04: yeni yazım formatı — sihir + dosya/index gidiş-dönüşü
    const sealed4 = await encryptBytesV2(msg, mk, 'selftest-id');
    if (!hasMagic4Bytes(sealed4)) return false;
    const { bytes: raw4, chaosSeed: seed4 } = await aesDecryptV2(sealed4, mk, 'selftest-id');
    chaosUnscramble(raw4, seed4);
    if (_td.decode(raw4) !== _td.decode(msg)) return false;
    const idx4 = await buildIndexV2Bytes(_te.encode('{"version":"1.0","items":[]}'), mk, 'p', 'q');
    if (!hasMagic4Bytes(idx4)) return false;
    const r4 = await unlockIndexV2(idx4, 'p', 'q');
    if (!Array.isArray(r4.index.items)) return false;

    if (mkToRecovery(mk).length < 50) return false;
    const mk2 = recoveryToMk(mkToRecovery(mk));
    if (!mk2.every((v, i) => v === mk[i])) return false;
    return true;
  } catch (e) {
    console.warn('[core] öz-test başarısız:', e);
    return false;
  }
}
