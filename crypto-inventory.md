# Crypto Inventory and PQC Migration Roadmap

This document records the cryptographic algorithms observed across the
repository, their current risk posture, and the recommended migration path
toward post-quantum security.

Scan ID: `8f77672f-8e10-4558-b895-e5be64ddec70`  
Base revision: `053d3e132ff70c47b1ab7b16429e06fb3d15699c`

---

## 1. Repository scope

| File | Library | Purpose |
|------|---------|---------|
| `noble-primitives.js` | `@noble/curves`, `@noble/hashes` | Algorithm showcase |
| `jose-all-examples.js` | `jose` | JOSE (JWS / JWE / JWT) showcase |
| `crypto-js-primitives.js` | `crypto-js` | Legacy cipher / digest showcase |
| `node-forge-primitives.js` | `node-forge` | PKI / cipher / digest showcase |
| `sodium-nacl-primitives.js` | `libsodium-wrappers-sumo` | Secretbox / box / sign showcase |
| `password-hashing-examples.js` | `bcrypt`, `argon2`, `node:crypto` | Password hashing showcase |
| `weak-random-primitives.js` | *(none)* | Intentionally insecure PRNG showcase |

All files are **demonstration / educational** code.  None implements a
production protocol.  The risk items below are labelled relative to what a
production system derived from these examples would inherit.

---

## 2. Key-agreement (ECDH)

| Asset ID | Algorithm | File | Line | PQC status |
|----------|-----------|------|------|-----------|
| `56c2f277` | P-256 ECDH | `noble-primitives.js` | 221 | ❌ Not PQC |
| `160d6b21` | P-384 ECDH | `noble-primitives.js` | 227 | ❌ Not PQC |
| `76fd4fe0` | P-521 ECDH | `noble-primitives.js` | 233 | ❌ Not PQC |
| `09fb5422` | X448 ECDH | `noble-primitives.js` | 248 | ❌ Not PQC |

**X25519** (also in `noble-primitives.js`) is not flagged but shares the same
classical-only posture.

**Risk:** A cryptographically relevant quantum computer running Shor's
algorithm can recover the shared secret from public key material for all
elliptic-curve and finite-field Diffie-Hellman schemes.

**Migration target:** Hybrid X25519 + ML-KEM-768 (FIPS 203).

| Step | Action | Owner / prerequisite |
|------|--------|----------------------|
| 1 | Wait for `@noble/post-quantum` or equivalent to expose `ml_kem768` | Library maintainer |
| 2 | Implement hybrid combiner: `combinedSecret = HKDF(X25519_secret ∥ ML-KEM_secret, context)` using a standard combiner (e.g. draft-ietf-tls-hybrid-design) | Application team |
| 3 | Negotiate capability with peer; fall back to X25519-only until peer upgrades | Protocol design |
| 4 | Retire ECDH-only paths after peer fleet has migrated | Application team |

**Do not** implement a custom combiner.  Use an IETF- or NIST-specified
construction once one is published for your protocol.

---

## 3. Digital signatures

| Asset ID | Algorithm | File | Line | PQC status |
|----------|-----------|------|------|-----------|
| `29d6a588` | ECDSA P-256 | `noble-primitives.js` | 490 | ❌ Not PQC |
| `199ee1fb` | ECDSA P-384 | `noble-primitives.js` | 496 | ❌ Not PQC |
| `21743102` | ECDSA P-521 | `noble-primitives.js` | 502 | ❌ Not PQC |
| `8591f7ee` | Ed25519 | `noble-primitives.js` | 511 | ❌ Not PQC |
| `528d172a` | secp256k1 + Keccak-256 | `noble-primitives.js` | 645 | ❌ Not PQC (protocol-mandated) |

**Already PQC-ready:**

| Asset ID | Algorithm | File | Line | PQC status |
|----------|-----------|------|------|-----------|
| `94c95817` | ML-DSA-65 verify | `jose-all-examples.js` | 221 | ✅ PQC ready |

`jose-all-examples.js` demonstrates end-to-end ML-DSA-65 signing and
verification (JWS/JWT) using the `jose` package.  This is the target
algorithm for new signature use cases.

**secp256k1 + Keccak-256 special case:**  
This combination is mandated by the Ethereum protocol for transaction and
message signing.  It **must not** be replaced by application code alone;
migration requires an Ethereum Improvement Proposal (EIP) and network-wide
adoption.  Treat this finding as `not_applicable` for unilateral application
remediation.

**Migration target for general signatures:** ML-DSA-65 or ML-DSA-87
(FIPS 204 / CRYSTALS-Dilithium).

| Step | Action |
|------|--------|
| 1 | Add ML-DSA key generation and ML-DSA signing to new data |
| 2 | Dual-sign during transition: attach both ECDSA and ML-DSA signatures |
| 3 | Migrate verifiers to accept ML-DSA first (readers before writers) |
| 4 | Once all verifiers support ML-DSA, retire ECDSA signing |
| 5 | Retain ECDSA verification until stored signatures expire / are replaced |

---

## 4. Encryption / key encapsulation

| Asset ID | Algorithm | File | Line | PQC status |
|----------|-----------|------|------|-----------|
| `538c0670` | RSA-OAEP-256 (JWE, 2048-bit) | `jose-all-examples.js` | 553 | ❌ Not PQC |

**Risk:** RSA-2048 provides approximately 112 bits of classical security.
Shor's algorithm can break RSA key encapsulation on a quantum computer.
NIST recommends transitioning away from RSA-2048 by 2030 (SP 800-131Ar2).

**Migration target:** ML-KEM-768 (FIPS 203) as the JWE key-management
algorithm, once the `jose` package exposes it (tracked in
`draft-ietf-jose-pqc-kem`).

**Interim mitigation (until library support arrives):**
- Increase RSA modulus from 2048 to 4096 bits for new keys.
- Use `dir` (direct) key management with AES-256-GCM for symmetric
  encryption where the KEM is not needed (already demonstrated in
  Sections 14-15 and 17 of `jose-all-examples.js`).

**Blocked on:** `jose` package support for ML-KEM JWE algorithms.

---

## 5. Hash functions

| Asset ID | Algorithm | File | Line | PQC status | Action |
|----------|-----------|------|------|-----------|--------|
| `160cf1be` | SHA-1 | `noble-primitives.js` | 1045 | ⚠ Not PQC-relevant (symmetric) but broken for collision resistance | Do not use for new designs; replace with SHA-256 or SHA-3 |
| `9b380886` | SHAKE128 | `noble-primitives.js` | 955 | ✅ Low risk | Retain; XOF used internally by PQC algorithms |

**SHA-1 specific guidance:**

SHA-1 is broken for collision resistance (SHAttered 2017; SHA-1 is a
Shambles 2020).  Acceptable **only** for:

- Protocol interoperability where the peer mandates SHA-1 and cannot be
  upgraded (e.g. legacy TLS certificate chains)
- Non-security checksums where an attacker cannot control the input

Do not use SHA-1 for:
- Digital signature pre-hashing
- HMAC in new systems (use HMAC-SHA-256 or HMAC-SHA-3)
- Password hashing or key derivation
- Certificate fingerprints exposed to end users

---

## 6. Symmetric encryption

The repository demonstrates AES-GCM-256, AES-CBC, and direct key management
(`dir`) with A256GCM.  These are post-quantum symmetric algorithms at 128-bit
quantum security (Grover's algorithm halves the effective key length to 128
bits for a 256-bit key).  AES-256-GCM is acceptable for post-quantum
symmetric use; no migration is needed.

---

## 7. Password hashing

`password-hashing-examples.js` demonstrates Argon2id, bcrypt, PBKDF2-SHA-256/SHA-512,
and scrypt.  Argon2id (the default) and scrypt are strong modern choices.
No PQC concerns apply to password hashing.

---

## 8. Random number generation

`weak-random-primitives.js` is an intentional demonstration of **insecure**
PRNGs (Math.random, LCG, xorshift).  It is explicitly labelled as insecure
in its own file header.  Production code must use `node:crypto.randomBytes()`
or the Web Crypto `crypto.getRandomValues()` API.

---

## 9. Files that cannot be edited (REDACTED credentials)

The following files contain REDACTED credential values and cannot be patched
in this automated run.  They require manual review:

- `crypto-js-primitives.js` – uses SHA-1 in `testDigests()` (same educational
  context as `noble-primitives.js`; no production path identified)
- `sodium-nacl-primitives.js` – uses Ed25519 signatures via libsodium (same
  issue as `noble-primitives.js` ECDSA; Sodium's Ed25519 is a good classical
  choice but not PQC-safe)
- `node-forge-primitives.js` – uses RSA-PKCS1-v1.5 encryption/decryption and
  SHA-1 digests in a PKI demonstration context

These files should be annotated with the same PQC migration notes once their
credential values no longer prevent editing.

---

## 10. External dependencies and blockers

| Dependency | Current state | Required for |
|------------|--------------|-------------|
| `@noble/curves` ML-KEM module | Not yet released | Hybrid ECDH + ML-KEM in `noble-primitives.js` |
| `jose` ML-KEM JWE support | Not yet released (`draft-ietf-jose-pqc-kem`) | Replacing RSA-OAEP-256 in `jose-all-examples.js` |
| Live key rotation | Out of scope (no live keys in this repo) | Production migration |

---

*Last updated by automated crypto remediation pass.*
