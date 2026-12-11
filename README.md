# @noologos/noovault-core

**NooVault's zero-knowledge encryption engine** — the exact cryptographic
code that runs in production at [noovault.tr](https://noovault.tr), released
under MIT for independent verification and reuse.

A pure, framework-agnostic **ES module**: no DOM, no `window`, no `document`.
Runs identically in browsers, Web Workers, Tauri (desktop) and Node.js ≥18.

```
npm test          # 52 unit tests, zero external dependencies
```

## Cryptographic primitives

| Primitive | Usage |
|---|---|
| **AES-256-GCM** | All payload, index, envelope and pointer encryption (12-byte IV, 16-byte tag) |
| **Argon2id** (t=3, m=64 MiB, p=1, 32 B) | Password+pepper → master key (`HKNEVC01`) and KEK derivation (`HKNEVC02`) |
| **PBKDF2-SHA256** (120k iter) | `HKNEVC03` fast mode + `NVDP2` PIN unwrap (310k) |
| **HKDF-SHA256** | Per-file / per-index sub-keys, BYOS config seal key |
| **ECDH P-256 + ECIES** | NVL transfer key wrapping (`nvlWrapKey`): ephemeral P-256 ECDH → HKDF → AES-GCM wrap of the 32-byte file key |
| **Chaos scrambling** (xorshift128+) | `HKNEVC01` post-encryption permutation layer keyed by an independent `chaosSeed` |
| **Ed25519 / HMAC-SHA256** | AWS SigV4 presigning in `storage-adapter.js` (BYOS direct-to-bucket uploads) |

## `.hknevc` binary container format

| Version | Magic | KDF | Layout |
|---|---|---|---|
| v1 | `HKNEVC01` (8 B) | Argon2id(password‖pepper, salt) | `magic ‖ salt(16) ‖ iv(12) ‖ AES-GCM(chaos(ct))` |
| v2 | `HKNEVC02` | Argon2id KEK wraps random file key | `magic ‖ kekSalt(16) ‖ kekIv(12) ‖ wrappedFK(48) ‖ iv(12) ‖ AES-GCM(fk, ct)` |
| v3 | `HKNEVC03` | PBKDF2-SHA256 120k | `magic ‖ salt(16) ‖ iv(12) ‖ wrappedFK(48) ‖ iv2(12) ‖ AES-GCM(fk, ct)` |

Other wire formats: `NVTRF1|/2|/3|` transfer packages, `NVDP1/2` PIN
envelopes, `NVTOK001/002` vault-index envelopes, `NVBYOS1` storage pointers,
`RC-…` master-key recovery codes.

## Threat model (zero-knowledge)

- Plaintext file bytes, file names, passwords and keys **never leave the
  client**. The server stores ciphertext blobs, salted KDF envelopes and
  presigned storage URLs only.
- Server compromise reveals: opaque `.evc`/`.hknevc` ciphertexts, SHA-256
  digests used for delivery/burn authorization, and transfer metadata
  (sizes, timestamps). No key material.
- BYOS mode goes further: the payload lands in *your own* S3/R2 bucket; the
  host stores only an `NVBYOS1` pointer sealed with the file key.

## Independent verification

1. `npm test` — 52 tests cover v1/v2/v3 round-trips, wrong-password
   rejection, ECDH wrap/unwrap, PIN envelopes, BYOS config sealing, SigV4
   signature chains (checked against an independent HMAC implementation)
   and `selfTest()`.
2. **Build integrity** — hash the files and compare with the signed
   manifest at `https://noovault.tr/integrity.json`:

   ```sh
   sha256sum noovault-core.js storage-adapter.js
   # or PowerShell: Get-FileHash .\noovault-core.js -Algorithm SHA256
   ```

3. **Known-answer decryption** — any `.hknevc` file produced by the site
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

MIT © Noologos / Mustafa Hakan Evci
