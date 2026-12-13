/* ============================================================================
 * NooVault Depolama Adaptörü — BYOS (Bring Your Own Storage)
 * ----------------------------------------------------------------------------
 * Geçici transfer deposunu soyutlar:
 *   'default'  → host sunucunun presigned R2 uç noktası (api/transfer-*.php)
 *   'byos_s3'  → kullanıcının kendi S3-uyumlu bucket'ı (Cloudflare R2, AWS S3,
 *                Wasabi, MinIO) — AWS Signature V4 imzalama TARAYICIDA,
 *                WebCrypto (HMAC-SHA256) ile yapılır; gizli anahtar hiçbir
 *                sunucuya gitmez.
 *
 * SIFIR-BİLGİ: Adaptör yalnızca opak şifreli blob taşır. BYOS anahtarları
 * `sealByosConfig` ile kullanıcının ana anahtarına (veya token köküne)
 * AES-256-GCM ile sarılıp localStorage'da tutulur — düz metin ASLA merkezi
 * sunucuya yazılmaz.
 *
 * Kullanım (tarayıcı):
 *   import { createStorageAdapter, sealByosConfig, openByosConfig } from
 *     './core/storage-adapter.js';
 *   const ad = createStorageAdapter({ mode: 'byos_s3', s3: cfg });
 *   await ad.test();                       // probe PUT + DELETE
 *   const put = await ad.uploadUrl(key);   // presigned PUT
 *   await ad.put(put, blob, onProgress);
 * ========================================================================== */

import { aesGcmRaw, hkdfDerive, u8ToB64, b64ToU8 } from './noovault-core.js';

const _te = new TextEncoder();
const _crypto = globalThis.crypto;

/* ─── HMAC / SHA-256 (WebCrypto) ──────────────────────────────────────────── */

export async function hmacSha256(keyBytes, data) {
  const k = await _crypto.subtle.importKey(
    'raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const msg = typeof data === 'string' ? _te.encode(data) : data;
  return new Uint8Array(await _crypto.subtle.sign('HMAC', k, msg));
}

export async function sha256Hex(data) {
  const msg = typeof data === 'string' ? _te.encode(data) : data;
  const d = new Uint8Array(await _crypto.subtle.digest('SHA-256', msg));
  return [...d].map(x => x.toString(16).padStart(2, '0')).join('');
}

const hexU8 = u8 => [...u8].map(x => x.toString(16).padStart(2, '0')).join('');

/** S3 URI kodlaması: segment bazında encode, '/' korunur (api/_r2.php ile aynı). */
export function s3Uri(path) {
  return path.split('/').map(encodeURIComponent).join('/')
    .replace(/%7E/g, '~');
}

/**
 * AWS Signature V4 presigned URL — api/_r2.php `r2_presign` ile birebir aynı
 * kanonik istek: UNSIGNED-PAYLOAD, tek imzalı başlık `host`, RFC3986 sorgu.
 *
 * @param {object} o {method, endpoint, region, bucket, objectKey,
 *                    accessKeyId, secretAccessKey, ttlSeconds, now}
 * @returns {Promise<string>} presigned URL
 */
export async function s3Presign(o) {
  const method = o.method || 'PUT';
  /* Presign ömrü en çok 15 dk — uzun ömürlü imza ele geçerse kötüye
   * kullanım penceresi büyür; istemci ne isterse üst sınır burada. */
  const ttl = Math.min(Math.max(30, o.ttlSeconds || 900), 900);
  const now = o.now ? new Date(o.now) : new Date();
  const host = new URL(o.endpoint).host;
  const path = '/' + s3Uri(o.bucket + '/' + o.objectKey);

  const iso = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, ''); // YYYYMMDDTHHMMSSZ
  const d8 = iso.slice(0, 8);
  const scope = `${d8}/${o.region || 'auto'}/s3/aws4_request`;

  const q = {
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Content-Sha256': 'UNSIGNED-PAYLOAD',
    'X-Amz-Credential': `${o.accessKeyId}/${scope}`,
    'X-Amz-Date': iso,
    'X-Amz-Expires': String(ttl),
    'X-Amz-SignedHeaders': 'host',
  };
  const query = Object.keys(q).sort()
    .map(k => `${encodeURIComponent(k)}=${encodeURIComponent(q[k])}`).join('&');

  const canonical = `${method}\n${path}\n${query}\nhost:${host}\n\nhost\nUNSIGNED-PAYLOAD`;
  const sts = `AWS4-HMAC-SHA256\n${iso}\n${scope}\n${await sha256Hex(_te.encode(canonical))}`;

  const kDate = await hmacSha256(_te.encode('AWS4' + o.secretAccessKey), d8);
  const kRegion = await hmacSha256(kDate, o.region || 'auto');
  const kService = await hmacSha256(kRegion, 's3');
  const kSign = await hmacSha256(kService, 'aws4_request');
  const sig = hexU8(await hmacSha256(kSign, sts));

  return `https://${host}${path}?${query}&X-Amz-Signature=${sig}`;
}

/* ─── BYOS yapılandırma zarfı ────────────────────────────────────────────────
 * {iv(12) | AES-256-GCM(json)} — anahtar hkdfDerive(masterKey,'nv:byos:cfg:v1')
 * masterKey: kasa ana anahtarı (session.mk) veya token-kökü türevi. */

export async function sealByosConfig(masterKey, cfg) {
  const key = await hkdfDerive(masterKey, 'nv:byos:cfg:v1', 32);
  const iv = _crypto.getRandomValues(new Uint8Array(12));
  const ct = await aesGcmRaw(key, iv, _te.encode(JSON.stringify(cfg)), true);
  key.fill(0);
  const out = new Uint8Array(12 + ct.length);
  out.set(iv, 0); out.set(ct, 12);
  return u8ToB64(out);
}

export async function openByosConfig(masterKey, b64) {
  const raw = b64ToU8(b64);
  if (raw.length < 29) throw new Error('BYOS yapılandırması bozuk.');
  const key = await hkdfDerive(masterKey, 'nv:byos:cfg:v1', 32);
  try {
    const pt = await aesGcmRaw(key, raw.slice(0, 12), raw.slice(12), false);
    const cfg = JSON.parse(new TextDecoder().decode(pt));
    if (!cfg || cfg.mode !== 'byos_s3' || !cfg.s3) throw new Error('BYOS yapılandırması bozuk.');
    return cfg;
  } finally { key.fill(0); }
}

/* ─── Aktarım katmanı (enjekte edilebilir) ──────────────────────────────────
 * put: XMLHttpRequest ile ilerleme destekli PUT (tarayıcıda); yoksa fetch.
 * get/del: fetch. Node/SDK ortamında dışarıdan verilebilir. */

function defaultTransport() {
  /* NooVault Desktop'ta presigned istekler WebView CORS'una takılır —
   * NvDesktop köprüsü Rust tarafındaki origin'siz HTTP'ye delege eder. */
  const d = () => (typeof window !== 'undefined' && window.NvDesktop) || null;
  return {
    put(url, data, onprog) {
      const nd = d();
      if (nd && nd.nativePut && /^https?:\/\//i.test(url)) return nd.nativePut(url, data, onprog);
      if (typeof XMLHttpRequest !== 'undefined') {
        return new Promise((res, rej) => {
          const x = new XMLHttpRequest();
          x.open('PUT', url);
          if (onprog) x.upload.onprogress = e => { if (e.lengthComputable) onprog(e.loaded / e.total); };
          x.onload = () => (x.status >= 200 && x.status < 300) ? res() : rej(new Error('Yükleme reddedildi (HTTP ' + x.status + ').'));
          x.onerror = () => rej(new Error('Yükleme ağ/CORS hatası (HTTP 0).'));
          x.send(data);
        });
      }
      return fetch(url, { method: 'PUT', body: data })
        .then(r => { if (!r.ok) throw new Error('Yükleme reddedildi (HTTP ' + r.status + ').'); });
    },
    async get(url) {
      const nd = d();
      if (nd && nd.nativeGet && /^https?:\/\//i.test(url)) return (await nd.nativeGet(url)).bytes;
      const r = await fetch(url);
      if (!r.ok) throw new Error('İndirme başarısız: HTTP ' + r.status);
      return new Uint8Array(await r.arrayBuffer());
    },
    async del(url) {
      const nd = d();
      if (nd && nd.nativeStatus && /^https?:\/\//i.test(url)) {
        const st = await nd.nativeStatus('DELETE', url);
        if (!((st >= 200 && st < 300) || st === 204)) throw new Error('Silme reddedildi (HTTP ' + st + ').');
        return;
      }
      const r = await fetch(url, { method: 'DELETE' });
      if (!r.ok && r.status !== 204) throw new Error('Silme başarısız: HTTP ' + r.status);
    },
    async head(url) {
      const nd = d();
      if (nd && nd.nativeStatus && /^https?:\/\//i.test(url)) return nd.nativeStatus('HEAD', url);
      const r = await fetch(url, { method: 'HEAD' });
      return r.status;
    }
  };
}

/* ─── Adaptör fabrikası ───────────────────────────────────────────────────── */

/**
 * @param {object} cfg
 *   mode 'default'   → host: {createRecord(body)→{id,upload_url}, openRecord(id)→{download_url,...}}
 *   mode 'byos_s3'   → s3:   {endpoint, region, bucket, accessKeyId, secretAccessKey}
 *   transport        → {put,get,del,head} (opsiyonel; tarayıcı varsayılanı)
 * @returns {{mode, uploadUrl, downloadUrl, upload, download, remove, test}}
 */
export function createStorageAdapter(cfg = {}) {
  const t = cfg.transport || defaultTransport();

  /* ── byos_s3: istemci-taraflı SigV4, doğrudan kullanıcı bucket'ına ── */
  if (cfg.mode === 'byos_s3') {
    const s3 = cfg.s3 || {};
    for (const k of ['endpoint', 'bucket', 'accessKeyId', 'secretAccessKey']) {
      if (!s3[k]) throw new Error(`BYOS eksik alan: ${k}`);
    }
    const presign = (method, objectKey, ttl) =>
      s3Presign({ method, objectKey, ttlSeconds: ttl, ...s3 });

    return {
      mode: 'byos_s3',
      /** Nesne anahtarı → presigned PUT URL (istemcide üretilir). */
      uploadUrl: (objectKey, ttl = 900) => presign('PUT', objectKey, ttl),
      downloadUrl: (objectKey, ttl = 900) => presign('GET', objectKey, ttl),
      deleteUrl: (objectKey, ttl = 300) => presign('DELETE', objectKey, ttl),
      /** Şifreli blob'u kullanıcının bucket'ına yükler. */
      async upload(objectKey, bytes, onprog, ttl = 900) {
        await t.put(await presign('PUT', objectKey, ttl), bytes, onprog);
      },
      async download(objectKey, ttl = 900) {
        return t.get(await presign('GET', objectKey, ttl));
      },
      async remove(objectKey) {
        await t.del(await presign('DELETE', objectKey, 300));
      },
      /** Bağlantı testi: küçük probe nesnesi PUT → HEAD → DELETE. */
      async test() {
        const probe = `nv-probe/${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}.txt`;
        const body = _te.encode('noovault byos probe');
        try {
          const t0 = Date.now();
          await t.put(await presign('PUT', probe, 300), body, null);
          const ms = Date.now() - t0;
          await t.del(await presign('DELETE', probe, 300)).catch(() => { });
          return { ok: true, ms };
        } catch (e) {
          const hint = /Failed to fetch|NetworkError|CORS|ağ/i.test(String(e && e.message))
            ? 'CORS engeli olabilir — bucket CORS kurallarına bu alan adını ekleyin.'
            : '';
          return { ok: false, error: String(e && e.message || e), hint };
        }
      }
    };
  }

  /* ── default: host presigned uç noktaları (mevcut akış) ── */
  const host = cfg.host || {};
  if (typeof host.createRecord !== 'function' || typeof host.openRecord !== 'function') {
    throw new Error("default adaptör için host.createRecord/host.openRecord gerekli.");
  }
  return {
    mode: 'default',
    /** Transfer kaydı açar → {id, uploadUrl}. objectKey host'ta üretilir. */
    async createUpload(recordBody) {
      const tr = await host.createRecord(recordBody);
      return { id: tr.id, uploadUrl: tr.upload_url, expires_at: tr.expires_at };
    },
    async openDownload(id, extra = {}) {
      const j = await host.openRecord(id, extra);
      return j; // {download_url, wrapped_file_key, ...}
    },
    async upload(url, bytes, onprog) { await t.put(url, bytes, onprog); },
    async download(url) { return t.get(url); },
    async remove(id, body = {}) {
      if (typeof host.revokeRecord === 'function') return host.revokeRecord(id, body);
    },
    async test() {
      try { await host.ping?.(); return { ok: true }; }
      catch (e) { return { ok: false, error: String(e && e.message || e) }; }
    }
  };
}

/** Presigned URL'den nesne anahtarını ayıklar (…/bucket/<key>?…). */
export function objectKeyFromPresigned(url, bucket) {
  try {
    const p = decodeURIComponent(new URL(url).pathname);
    const seg = '/' + bucket + '/';
    const i = p.indexOf(seg);
    return i >= 0 ? p.slice(i + seg.length) : p.replace(/^\//, '');
  } catch { return ''; }
}
