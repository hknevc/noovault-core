# @noologos/noovault-core

**NooVault's zero-knowledge encryption engine** — the exact cryptographic
code that runs in production at [noovault.tr](https://noovault.tr), released
under MIT for independent verification and reuse.

A pure, framework-agnostic **ES module**: no DOM, no `window`, no `document`.
Runs identically in browsers, Web Workers, Tauri (desktop) and Node.js ≥18.

```
npm test          # 88 unit tests, zero external dependencies
```

## Cryptographic primitives

| Primitive | Usage |
|---|---|
| **AES-256-GCM** | All payload, index, envelope and pointer encryption (12-byte IV, 16-byte tag) |
| **Argon2id** (t=3, m=64 MiB, p=1, 32 B) | Password+pepper → master key (`HKNEVC01`) and KEK derivation (`EVC04`, `HKNEVC02`) |
| **PBKDF2-SHA256** (120k iter) | `HKNEVC03` legacy read-only + `NVDP2` PIN unwrap (310k) |
| **HKDF-SHA256** | Per-file / per-index sub-keys, BYOS config seal key, hybrid KEX combiner |
| **ECDH P-256 + ML-KEM-768** (hybrid, NIST FIPS 203) | NVL transfer key wrapping (`nvlWrapKey`): ephemeral P-256 ECDH + ML-KEM-768 encapsulation → `HKDF-SHA256(ecdh‖kem, "NooVault-Hybrid-PQ-v2")` → AES-GCM wrap of the 32-byte file key; legacy `ECDH-P256` v1 envelopes still open |
| **Chaos scrambling** (xorshift128+) | Pre-encryption permutation layer (`HKNEVC01/02`, `EVC04`) keyed by an independent `chaosSeed` — applied to plaintext *before* AES-GCM so GCM tags stay intact |
| **Ed25519 / HMAC-SHA256** | AWS SigV4 presigning in `storage-adapter.js` (BYOS direct-to-bucket uploads) |

## `.evc` binary container format

| Version | Magic | Status | KDF | Layout |
|---|---|---|---|---|
| **EVC04** | `EVC04` + NUL pad (8 B) | **current write standard** | Argon2id KEK wraps MK | `magic ‖ kekSalt(16) ‖ kekIv(12) ‖ wrappedMK(48) ‖ iv(12) ‖ AES-GCM(fk, chaos(ct))` |
| v3 | `HKNEVC03` | legacy read-only | PBKDF2-SHA256 120k | `magic ‖ salt(16) ‖ iv(12) ‖ wrappedFK(48) ‖ iv2(12) ‖ AES-GCM(fk, ct)` |
| v2 | `HKNEVC02` | legacy read-only | Argon2id KEK wraps MK | `magic ‖ kekSalt(16) ‖ kekIv(12) ‖ wrappedMK(48) ‖ iv(12) ‖ AES-GCM(fk, chaos(ct))` |
| v1 | `HKNEVC01` (8 B) | legacy read-only | Argon2id(password‖pepper, salt) → 16 B key | `magic ‖ salt(16) ‖ iv(12) ‖ AES-128-GCM(chaos(pt))` |

> **Security note — role of the chaos layer:** chaos scrambling is **not** a
> confidentiality layer; security rests on `AES-256-GCM` + `Argon2id` + `HKDF`
> alone. Scrambling is an additional **data transform** that disperses plaintext
> patterns before GCM — its seed is derived from the same HKDF output as the
> file key, which is why back-compat readers probe legacy round counts
> (`0..4` + the legacy-JS lane).
>
> **Roadmap — `EVC05`:** the next container version will extend `AES-GCM` AAD
> to bind the file version, file ID and the index/data context split
> (closing context-shuffling with authenticated additional data).

`EVC04` bodies are byte-identical to the `HKNEVC02` pipeline — only the magic
differs. Pipeline order: `Argon2id KEK → MK wrap (index only) → HKDF file key
→ chaos scrambling first → AES-256-GCM`; scrambling is pre-encryption, so the
GCM integrity tag always covers the exact stored body. Per-file data blocks
omit the KEK section: `magic ‖ iv(12) ‖ AES-256-GCM(HKDF(mk,"hknevc:v2:file:"+id), chaos(pt))`.

Other wire formats: `NVTRF1|/2|/3|` transfer packages, `NVDP1/2` PIN
envelopes, `NVTOK001/002` vault-index envelopes, `NVBYOS1` storage pointers,
`RC-…` master-key recovery codes.

## Threat model (zero-knowledge)

- Plaintext file bytes, file names, passwords and keys **never leave the
  client**. The server stores ciphertext blobs, salted KDF envelopes and
  presigned storage URLs only.
- Server compromise reveals: opaque `.evc` ciphertexts, SHA-256
  digests used for delivery/burn authorization, and transfer metadata
  (sizes, timestamps). No key material.
- BYOS mode goes further: the payload lands in *your own* S3/R2 bucket; the
  host stores only an `NVBYOS1` pointer sealed with the file key.

## Independent verification

1. `npm test` — 88 tests in `tests/core.test.mjs` cover EVC04 seal/round-trip
   (incl. GZIP/WEBP record-payload regression), HKNEVC01/02/03 legacy reads,
   NVTOK002 token-envelope end-to-end, wrong-password rejection, ECDH
   wrap/unwrap, PIN envelopes, BYOS config sealing, SigV4 signature chains
   (checked against an independent HMAC implementation) and `selfTest()`.
2. **Build integrity** — hash the files and compare with the signed
   manifest at `https://noovault.tr/integrity.json`:

   ```sh
   sha256sum noovault-core.js storage-adapter.js
   # or PowerShell: Get-FileHash .\noovault-core.js -Algorithm SHA256
   ```

3. **Known-answer decryption** — any `.evc` file produced by the site
   decrypts with this module alone:

   ```js
   import * as NV from './noovault-core.js';
   import factory from './vendor/argon2-bundled.min.js';
   const argon2 = await factory({ wasmBinary: readFileSync('vendor/argon2.wasm') });
   NV.configure({ argon2 });
   const { bytes } = await NV.decryptVault(fileBytes, 'password', 'pepper');
   ```

## API surface

`encryptVault` / `decryptVault` · `createVaultIndex` / `unlockVaultIndex` ·
`nvlSealFile` / `nvlSealWithKey` / `nvlOpenWithKey` / `nvlWrapKey` /
`nvlUnwrapKey` · `createTransferStream` / `decryptTransferStream` ·
`dropWrapKey` / `dropUnwrapKey` · `nvlSealByosPointer` /
`nvlOpenByosPointer` · `nvlDeriveTokenIdentity` · `mkToRecovery` /
`recoveryToMk` · `hkdfDerive` · `aesGcmRaw` · `configure()` · `selfTest()`

`storage-adapter.js`: `createStorageAdapter({mode:'default'|'byos_s3'})`,
`s3Presign`, `sealByosConfig` / `openByosConfig`.

## License

**MIT © Noologos / Mustafa Hakan Evci** — covers the `.evc` container core
and verifier only: every format documented here (EVC04, HKNEVC01/02/03,
NVTRF*, NVTOK*, NVDP*, NVBYOS1), all KDFs, wrapping and chaos layers.

The **proprietary NooVault cloud services are outside MIT scope**: the
`NooVault Connect` sync relay, Reverse Courier (`Evrak Talep Et`) server
infrastructure, Dead Man's Switch automation and the commercial admin
dashboard (`admin-vault.php`, `api/`).
