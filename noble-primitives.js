/**
 * noble-primitives.js
 *
 * Demonstrates primitives from:
 *
 * noble/
 *   curves.rules.ts
 *   signatures.rules.ts
 *   hashes.rules.ts
 *
 * Packages:
 *
 *   @noble/curves
 *   @noble/hashes
 *
 * Install:
 *
 *   npm install @noble/curves @noble/hashes
 *
 * Run:
 *
 *   node noble-primitives.js
 *
 * This file uses dynamic import() because Noble v2 is ESM.
 *
 * ─────────────────────────────────────────────────────────
 * CRYPTO INVENTORY AND PQC MIGRATION STATUS
 * ─────────────────────────────────────────────────────────
 *
 * This file is an educational demonstration of @noble/curves
 * and @noble/hashes primitives.  It intentionally exercises
 * every algorithm the libraries expose, including algorithms
 * that are NOT suitable for new production use.
 *
 * Key-agreement (ECDH) – Section 1
 * ---------------------------------
 * P-256, P-384, P-521, secp256k1, X25519, X448, Brainpool:
 *   • Classic ECDH is not post-quantum secure.
 *   • For new key-exchange protocols prefer a hybrid:
 *       X25519 + ML-KEM-768  (see FIPS 203 / CRYSTALS-Kyber)
 *     where the peer can support it.
 *   • ML-KEM is not yet included in @noble/curves; migration
 *     depends on library support.  See jose-all-examples.js
 *     for the current state of PQC in the JOSE stack.
 *   • X25519 and X448 are retained as the preferred classical
 *     algorithms pending hybrid-KEM availability.
 *
 * Digital signatures – Section 3
 * --------------------------------
 * ECDSA (P-256/P-384/P-521/secp256k1), Ed25519, Ed448:
 *   • Classical signatures are not post-quantum secure.
 *   • The post-quantum replacement standardised by NIST is
 *     ML-DSA (FIPS 204 / CRYSTALS-Dilithium).
 *   • jose-all-examples.js already demonstrates ML-DSA-65
 *     using the `jose` package.
 *   • The secp256k1 Keccak-256 prehash example (Section 5)
 *     is Ethereum-protocol–mandated; it must not be changed
 *     unilaterally because doing so would break on-chain
 *     signature verification.
 *
 * Legacy hashes – Section 10
 * ---------------------------
 * SHA-1, MD5:
 *   • Both are cryptographically broken for collision
 *     resistance.  Do not use them in new designs for
 *     integrity, digital signatures, or password hashing.
 *   • They appear here only to document the library API.
 *     Existing callers that require them for interoperability
 *     (e.g. TLS 1.2 compatibility, legacy file formats) may
 *     retain them until migration is possible.
 *   • SHA-256 or SHA-3 are the recommended replacements.
 *
 * SHAKE128 / SHAKE256 – Section 8
 * --------------------------------
 *   • Extendable-output functions (XOFs).  Low PQC-relevance
 *     for general hashing; they are used internally by some
 *     PQC algorithms (ML-KEM, ML-DSA).  Safe to retain.
 * ─────────────────────────────────────────────────────────
 */

'use strict';

const assert = require('node:assert/strict');

const MESSAGE_TEXT =
  'The British are coming!';

const MODIFIED_MESSAGE_TEXT =
  'The British are not coming!';

const encoder = new TextEncoder();

const MESSAGE = encoder.encode(
  MESSAGE_TEXT
);

const MODIFIED_MESSAGE = encoder.encode(
  MODIFIED_MESSAGE_TEXT
);

/**
 * Print a section heading.
 */
function section(title) {
  console.log(
    `\n${'='.repeat(72)}`
  );

  console.log(title);

  console.log(
    '='.repeat(72)
  );
}

/**
 * Short hexadecimal preview.
 */
function preview(
  bytes,
  bytesToHex,
  length = 16
) {
  const value = bytesToHex(bytes);

  return value.length > length * 2
    ? `${value.slice(0, length * 2)}...`
    : value;
}

/**
 * Compare Uint8Arrays.
 */
function equalBytes(
  first,
  second
) {
  if (
    first.length !== second.length
  ) {
    return false;
  }

  for (
    let i = 0;
    i < first.length;
    i++
  ) {
    if (first[i] !== second[i]) {
      return false;
    }
  }

  return true;
}

/* ========================================================================== */
/* 1. CURVES                                                                  */
/* ========================================================================== */

/*
 * PQC NOTE – ECDH key agreement
 * ───────────────────────────────────────────────────────────────────────────
 * All curves below perform classical Diffie-Hellman key agreement.
 * They are NOT post-quantum secure.
 *
 * Recommended migration path (when both peers support it):
 *
 *   Classical-only (current)  →  Hybrid X25519 + ML-KEM-768 (FIPS 203)
 *
 * Until @noble/curves exposes ML-KEM, X25519 is the preferred classical
 * option for new code because:
 *   • Its small key/ciphertext size limits overhead in a future hybrid.
 *   • It has strong constant-time implementation properties.
 *
 * P-256, P-384, P-521, secp256k1, X448, and the Brainpool curves are
 * retained here for interoperability demonstration only.
 * ───────────────────────────────────────────────────────────────────────────
 */

/**
 * Test ECDH using one Noble curve.
 */
function testEcdh(
  name,
  curve,
  bytesToHex
) {
  const alice = curve.keygen();
  const bob = curve.keygen();

  /*
   * Alice:
   *
   * Alice private key + Bob public key
   */
  const aliceSharedSecret =
    curve.getSharedSecret(
      alice.secretKey,
      bob.publicKey
    );

  /*
   * Bob:
   *
   * Bob private key + Alice public key
   */
  const bobSharedSecret =
    curve.getSharedSecret(
      bob.secretKey,
      alice.publicKey
    );

  assert.equal(
    equalBytes(
      aliceSharedSecret,
      bobSharedSecret
    ),
    true
  );

  console.log(`\n${name}`);

  console.log(
    'Alice public key:',
    preview(
      alice.publicKey,
      bytesToHex
    )
  );

  console.log(
    'Bob public key:  ',
    preview(
      bob.publicKey,
      bytesToHex
    )
  );

  console.log(
    'Shared secret:   ',
    preview(
      aliceSharedSecret,
      bytesToHex
    )
  );

  console.log(
    'Shared secrets match:',
    equalBytes(
      aliceSharedSecret,
      bobSharedSecret
    )
  );
}

/**
 * Test the main ECDH-capable curves.
 */
function testCurves(
  curves,
  bytesToHex
) {
  section(
    '1. Elliptic-curve key agreement'
  );

  const {
    secp256k1,

    p256,
    p384,
    p521,

    x25519,
    x448,

    brainpoolP256r1,
    brainpoolP384r1,
    brainpoolP512r1,
  } = curves;

  /*
   * secp256k1 ECDH
   */
  testEcdh(
    'secp256k1 ECDH',
    secp256k1,
    bytesToHex
  );

  /*
   * NIST curves
   */
  testEcdh(
    'P-256 ECDH',
    p256,
    bytesToHex
  );

  testEcdh(
    'P-384 ECDH',
    p384,
    bytesToHex
  );

  testEcdh(
    'P-521 ECDH',
    p521,
    bytesToHex
  );

  /*
   * Montgomery curves
   */
  testEcdh(
    'X25519',
    x25519,
    bytesToHex
  );

  testEcdh(
    'X448',
    x448,
    bytesToHex
  );

  /*
   * Brainpool curves
   */
  testEcdh(
    'Brainpool P256r1 ECDH',
    brainpoolP256r1,
    bytesToHex
  );

  testEcdh(
    'Brainpool P384r1 ECDH',
    brainpoolP384r1,
    bytesToHex
  );

  testEcdh(
    'Brainpool P512r1 ECDH',
    brainpoolP512r1,
    bytesToHex
  );
}

/**
 * Basic elliptic-curve point operations.
 */
function testCurvePoints(
  secp256k1,
  bytesToHex
) {
  section(
    '2. Elliptic-curve point operations'
  );

  const Point =
    secp256k1.Point;

  /*
   * Generator/base point G.
   */
  const G = Point.BASE;

  /*
   * 2G through scalar multiplication.
   */
  const twoG =
    G.multiply(2n);

  /*
   * G + G should also equal 2G.
   */
  const addedG =
    G.add(G);

  assert.equal(
    twoG.equals(addedG),
    true
  );

  console.log(
    'Base point G:',
    preview(
      G.toBytes(),
      bytesToHex
    )
  );

  console.log(
    '2G:',
    preview(
      twoG.toBytes(),
      bytesToHex
    )
  );

  console.log(
    'G + G equals 2G:',
    twoG.equals(addedG)
  );

  /*
   * Point serialization and parsing.
   */
  const serialized =
    twoG.toBytes();

  const parsed =
    Point.fromBytes(serialized);

  assert.equal(
    parsed.equals(twoG),
    true
  );

  console.log(
    'Serialized point:',
    preview(
      serialized,
      bytesToHex
    )
  );

  console.log(
    'Parsed point equals original:',
    parsed.equals(twoG)
  );
}

/* ========================================================================== */
/* 2. SIGNATURES                                                              */
/* ========================================================================== */

/*
 * PQC NOTE – Digital signatures
 * ───────────────────────────────────────────────────────────────────────────
 * ECDSA (all curves) and EdDSA (Ed25519, Ed448) are NOT post-quantum secure.
 *
 * NIST-standardised post-quantum signature algorithms (FIPS 204 / 206):
 *   • ML-DSA  (CRYSTALS-Dilithium)  – general-purpose; see jose-all-examples.js
 *   • SLH-DSA (SPHINCS+)            – hash-based, stateless alternative
 *
 * Migration approach for new systems:
 *   1. Add ML-DSA verification alongside existing ECDSA verification
 *      (dual-sign: sign with both, verify with either).
 *   2. Once all verifiers support ML-DSA, retire ECDSA signing.
 *   3. Keep old ECDSA verification paths until all stored signatures
 *      have been superseded.
 *
 * secp256k1 + Keccak-256 (Section 5) is Ethereum-protocol–mandated.
 * It must NOT be replaced unless the target chain adopts a new standard,
 * because existing contract code and tools verify secp256k1 ECDSA
 * signatures on-chain.
 * ───────────────────────────────────────────────────────────────────────────
 */

/**
 * Generic signature test for Noble schemes
 * exposing:
 *
 *   keygen()
 *   sign()
 *   verify()
 */
function testSignature(
  name,
  algorithm,
  bytesToHex
) {
  const {
    secretKey,
    publicKey,
  } = algorithm.keygen();

  const signature =
    algorithm.sign(
      MESSAGE,
      secretKey
    );

  const valid =
    algorithm.verify(
      signature,
      MESSAGE,
      publicKey
    );

  const modifiedValid =
    algorithm.verify(
      signature,
      MODIFIED_MESSAGE,
      publicKey
    );

  assert.equal(
    valid,
    true
  );

  assert.equal(
    modifiedValid,
    false
  );

  console.log(`\n${name}`);

  console.log(
    'Public key:',
    preview(
      publicKey,
      bytesToHex
    )
  );

  console.log(
    'Signature:',
    preview(
      signature,
      bytesToHex
    )
  );

  console.log(
    'Original message valid:',
    valid
  );

  console.log(
    'Modified message valid:',
    modifiedValid
  );
}

/**
 * Test standard Noble signature algorithms.
 */
function testSignatures(
  algorithms,
  bytesToHex
) {
  section(
    '3. Digital signatures'
  );

  const {
    secp256k1,
    schnorr,

    p256,
    p384,
    p521,

    ed25519,
    ed448,

    brainpoolP256r1,
    brainpoolP384r1,
    brainpoolP512r1,
  } = algorithms;

  /*
   * ECDSA over secp256k1
   */
  testSignature(
    'ECDSA secp256k1',
    secp256k1,
    bytesToHex
  );

  /*
   * BIP-340 Schnorr signatures.
   */
  testSignature(
    'Schnorr secp256k1',
    schnorr,
    bytesToHex
  );

  /*
   * NIST ECDSA curves.
   */
  testSignature(
    'ECDSA P-256',
    p256,
    bytesToHex
  );

  testSignature(
    'ECDSA P-384',
    p384,
    bytesToHex
  );

  testSignature(
    'ECDSA P-521',
    p521,
    bytesToHex
  );

  /*
   * Edwards EdDSA curves.
   */
  testSignature(
    'Ed25519',
    ed25519,
    bytesToHex
  );

  testSignature(
    'Ed448',
    ed448,
    bytesToHex
  );

  /*
   * Brainpool ECDSA curves.
   */
  testSignature(
    'ECDSA Brainpool P256r1',
    brainpoolP256r1,
    bytesToHex
  );

  testSignature(
    'ECDSA Brainpool P384r1',
    brainpoolP384r1,
    bytesToHex
  );

  testSignature(
    'ECDSA Brainpool P512r1',
    brainpoolP512r1,
    bytesToHex
  );
}

/**
 * Demonstrate ECDSA public-key recovery.
 */
function testRecoverableSignature(
  secp256k1,
  bytesToHex
) {
  section(
    '4. Recoverable secp256k1 ECDSA signature'
  );

  const {
    secretKey,
    publicKey,
  } = secp256k1.keygen();

  /*
   * "recovered" format adds the recovery byte
   * to the compact ECDSA signature.
   */
  const signature =
    secp256k1.sign(
      MESSAGE,
      secretKey,
      {
        format: 'recovered',
      }
    );

  const recoveredPublicKey =
    secp256k1.recoverPublicKey(
      signature,
      MESSAGE
    );

  assert.equal(
    equalBytes(
      publicKey,
      recoveredPublicKey
    ),
    true
  );

  console.log(
    'Signature:',
    preview(
      signature,
      bytesToHex
    )
  );

  console.log(
    'Original public key:',
    preview(
      publicKey,
      bytesToHex
    )
  );

  console.log(
    'Recovered public key:',
    preview(
      recoveredPublicKey,
      bytesToHex
    )
  );

  console.log(
    'Public keys match:',
    equalBytes(
      publicKey,
      recoveredPublicKey
    )
  );
}

/**
 * Demonstrate custom pre-hashing with ECDSA.
 */
function testPrehashedSignature(
  secp256k1,
  keccak_256,
  bytesToHex
) {
  section(
    '5. secp256k1 with custom Keccak-256 prehash'
  );

  const {
    secretKey,
    publicKey,
  } = secp256k1.keygen();

  /*
   * Noble v2 normally hashes ECDSA messages
   * internally.
   *
   * prehash: false tells it that we already
   * supplied the digest.
   */
  const messageDigest =
    keccak_256(MESSAGE);

  const signature =
    secp256k1.sign(
      messageDigest,
      secretKey,
      {
        prehash: false,
      }
    );

  const valid =
    secp256k1.verify(
      signature,
      messageDigest,
      publicKey,
      {
        prehash: false,
      }
    );

  assert.equal(
    valid,
    true
  );

  console.log(
    'Keccak-256:',
    bytesToHex(messageDigest)
  );

  console.log(
    'Signature:',
    preview(
      signature,
      bytesToHex
    )
  );

  console.log(
    'Signature valid:',
    valid
  );
}

/* ========================================================================== */
/* 3. BLS SIGNATURES                                                          */
/* ========================================================================== */

/**
 * Test BLS12-381 signatures.
 */
function testBlsSignatures(
  bls12_381
) {
  section(
    '6. BLS12-381 signatures'
  );

  /*
   * Long signatures:
   *
   * Public key in G1
   * Signature in G2
   */
  const longBls =
    bls12_381.longSignatures;

  const longKeys =
    longBls.keygen();

  /*
   * BLS first maps the message to a curve point.
   */
  const messagePoint =
    longBls.hash(MESSAGE);

  const longSignature =
    longBls.sign(
      messagePoint,
      longKeys.secretKey
    );

  const longValid =
    longBls.verify(
      longSignature,
      messagePoint,
      longKeys.publicKey
    );

  assert.equal(
    longValid,
    true
  );

  console.log(
    'Long BLS signature valid:',
    longValid
  );

  /*
   * Short signatures:
   *
   * Signature in G1
   * Public key in G2
   */
  const shortBls =
    bls12_381.shortSignatures;

  const shortPublicKey =
    shortBls.getPublicKey(
      longKeys.secretKey
    );

  const shortMessagePoint =
    shortBls.hash(MESSAGE);

  const shortSignature =
    shortBls.sign(
      shortMessagePoint,
      longKeys.secretKey
    );

  const shortValid =
    shortBls.verify(
      shortSignature,
      shortMessagePoint,
      shortPublicKey
    );

  assert.equal(
    shortValid,
    true
  );

  console.log(
    'Short BLS signature valid:',
    shortValid
  );
}

/* ========================================================================== */
/* 4. HASHES                                                                  */
/* ========================================================================== */

/**
 * Generic hash test.
 */
function testHash(
  name,
  hash,
  bytesToHex,
  options = undefined
) {
  const digest =
    options === undefined
      ? hash(MESSAGE)
      : hash(MESSAGE, options);

  console.log(
    `${name}:`,
    bytesToHex(digest)
  );

  return digest;
}

/**
 * Test SHA-2 hashes.
 */
function testSha2(
  hashes,
  bytesToHex
) {
  section(
    '7. SHA-2 hashes'
  );

  const {
    sha224,
    sha256,
    sha384,
    sha512,
    sha512_224,
    sha512_256,
  } = hashes;

  testHash(
    'SHA-224',
    sha224,
    bytesToHex
  );

  testHash(
    'SHA-256',
    sha256,
    bytesToHex
  );

  testHash(
    'SHA-384',
    sha384,
    bytesToHex
  );

  testHash(
    'SHA-512',
    sha512,
    bytesToHex
  );

  testHash(
    'SHA-512/224',
    sha512_224,
    bytesToHex
  );

  testHash(
    'SHA-512/256',
    sha512_256,
    bytesToHex
  );
}

/**
 * Test SHA-3, Keccak and SHAKE.
 */
function testSha3(
  hashes,
  bytesToHex
) {
  section(
    '8. SHA-3, Keccak, and SHAKE'
  );

  const {
    sha3_224,
    sha3_256,
    sha3_384,
    sha3_512,

    keccak_224,
    keccak_256,
    keccak_384,
    keccak_512,

    shake128,
    shake256,
  } = hashes;

  /*
   * FIPS SHA-3
   */
  testHash(
    'SHA3-224',
    sha3_224,
    bytesToHex
  );

  testHash(
    'SHA3-256',
    sha3_256,
    bytesToHex
  );

  testHash(
    'SHA3-384',
    sha3_384,
    bytesToHex
  );

  testHash(
    'SHA3-512',
    sha3_512,
    bytesToHex
  );

  /*
   * Original Keccak construction.
   */
  testHash(
    'Keccak-224',
    keccak_224,
    bytesToHex
  );

  testHash(
    'Keccak-256',
    keccak_256,
    bytesToHex
  );

  testHash(
    'Keccak-384',
    keccak_384,
    bytesToHex
  );

  testHash(
    'Keccak-512',
    keccak_512,
    bytesToHex
  );

  /*
   * SHAKE is an extendable-output function.
   *
   * dkLen controls output length in bytes.
   */
  testHash(
    'SHAKE128 32-byte output',
    shake128,
    bytesToHex,
    {
      dkLen: 32,
    }
  );

  testHash(
    'SHAKE256 64-byte output',
    shake256,
    bytesToHex,
    {
      dkLen: 64,
    }
  );
}

/**
 * Test BLAKE hash functions.
 */
function testBlake(
  hashes,
  bytesToHex
) {
  section(
    '9. BLAKE hashes'
  );

  const {
    blake2b,
    blake2s,
    blake3,
  } = hashes;

  testHash(
    'BLAKE2b',
    blake2b,
    bytesToHex
  );

  testHash(
    'BLAKE2s',
    blake2s,
    bytesToHex
  );

  testHash(
    'BLAKE3',
    blake3,
    bytesToHex
  );

  /*
   * BLAKE3 arbitrary output length.
   */
  testHash(
    'BLAKE3 64-byte output',
    blake3,
    bytesToHex,
    {
      dkLen: 64,
    }
  );
}

/**
 * Test legacy hashes.
 *
 * SECURITY NOTE
 * ─────────────────────────────────────────────────────────
 * SHA-1 and MD5 are cryptographically broken for collision
 * resistance.  Do NOT use them in new designs for:
 *
 *   - Integrity checks of untrusted data
 *   - Digital signatures (as the pre-hash algorithm)
 *   - Password hashing or key derivation
 *   - Generating unique identifiers where collision
 *     resistance matters
 *
 * Acceptable legacy uses (with documented risk acceptance):
 *
 *   - Protocol interoperability where the peer mandates
 *     SHA-1 and cannot be upgraded (e.g. some legacy TLS
 *     certificate chains, old S/MIME, git object IDs)
 *   - Non-security checksums (file deduplication, caches)
 *     where an attacker cannot control the input
 *
 * RIPEMD-160 has weaker security margins than SHA-256 but
 * is used in Bitcoin address generation (HASH160 = SHA-256
 * then RIPEMD-160); changing it would break compatibility.
 *
 * Recommended replacements: SHA-256, SHA-384, SHA-512,
 * or SHA-3 variants (sha3_256, sha3_512).
 * ─────────────────────────────────────────────────────────
 */
function testLegacyHashes(
  hashes,
  bytesToHex
) {
  section(
    '10. Legacy hashes (SHA-1, MD5 — do NOT use for new designs)'
  );

  const {
    md5,
    sha1,
    ripemd160,
  } = hashes;

  /*
   * MD5 – broken for collision resistance since 1996 (Dobbertin).
   * Retained here only to demonstrate the @noble/hashes API.
   * Use SHA-256 or SHA-3 for new code.
   */
  testHash(
    'MD5 [LEGACY – do not use for new designs]',
    md5,
    bytesToHex
  );

  /*
   * SHA-1 – practical chosen-prefix collision attacks exist
   * (SHAttered 2017, SHA-1 is a Shambles 2020).
   * Retained here only to demonstrate the @noble/hashes API.
   * Use SHA-256 or SHA-3 for new code.
   */
  testHash(
    'SHA-1 [LEGACY – do not use for new designs]',
    sha1,
    bytesToHex
  );

  /*
   * RIPEMD-160 – used in Bitcoin HASH160 (SHA-256 ∘ RIPEMD-160).
   * Acceptable only for Bitcoin address derivation or legacy
   * interoperability.
   */
  testHash(
    'RIPEMD-160',
    ripemd160,
    bytesToHex
  );
}

/**
 * Demonstrate incremental hashing.
 */
function testStreamingHash(
  sha256,
  bytesToHex
) {
  section(
    '11. Streaming SHA-256'
  );

  const streamingHash =
    sha256.create();

  streamingHash.update(
    encoder.encode(
      'The British '
    )
  );

  streamingHash.update(
    encoder.encode(
      'are coming!'
    )
  );

  const streamingDigest =
    streamingHash.digest();

  const oneShotDigest =
    sha256(MESSAGE);

  assert.equal(
    equalBytes(
      streamingDigest,
      oneShotDigest
    ),
    true
  );

  console.log(
    'Streaming SHA-256:',
    bytesToHex(
      streamingDigest
    )
  );

  console.log(
    'Matches one-shot SHA-256:',
    equalBytes(
      streamingDigest,
      oneShotDigest
    )
  );
}

/* ========================================================================== */
/* MAIN                                                                       */
/* ========================================================================== */

async function main() {
  /*
   * Noble v2 uses ESM subpath imports.
   *
   * Dynamic import() lets this remain a
   * normal CommonJS .js file.
   */

  const {
    secp256k1,
    schnorr,
  } = await import(
    '@noble/curves/secp256k1.js'
  );

  const {
    p256,
    p384,
    p521,
  } = await import(
    '@noble/curves/nist.js'
  );

  const {
    ed25519,
    x25519,
  } = await import(
    '@noble/curves/ed25519.js'
  );

  const {
    ed448,
    x448,
  } = await import(
    '@noble/curves/ed448.js'
  );

  const {
    brainpoolP256r1,
    brainpoolP384r1,
    brainpoolP512r1,
  } = await import(
    '@noble/curves/misc.js'
  );

  const {
    bls12_381,
  } = await import(
    '@noble/curves/bls12-381.js'
  );

  /*
   * Hash algorithms.
   */
  const {
    sha224,
    sha256,
    sha384,
    sha512,
    sha512_224,
    sha512_256,
  } = await import(
    '@noble/hashes/sha2.js'
  );

  const {
    sha3_224,
    sha3_256,
    sha3_384,
    sha3_512,

    keccak_224,
    keccak_256,
    keccak_384,
    keccak_512,

    shake128,
    shake256,
  } = await import(
    '@noble/hashes/sha3.js'
  );

  const {
    blake2b,
    blake2s,
  } = await import(
    '@noble/hashes/blake2.js'
  );

  const {
    blake3,
  } = await import(
    '@noble/hashes/blake3.js'
  );

  const {
    md5,
    sha1,
    ripemd160,
  } = await import(
    '@noble/hashes/legacy.js'
  );

  const {
    bytesToHex,
  } = await import(
    '@noble/hashes/utils.js'
  );

  /*
   * Collect algorithms so the test functions
   * remain easy to read.
   */
  const curveAlgorithms = {
    secp256k1,

    p256,
    p384,
    p521,

    x25519,
    x448,

    brainpoolP256r1,
    brainpoolP384r1,
    brainpoolP512r1,
  };

  const signatureAlgorithms = {
    secp256k1,
    schnorr,

    p256,
    p384,
    p521,

    ed25519,
    ed448,

    brainpoolP256r1,
    brainpoolP384r1,
    brainpoolP512r1,
  };

  const sha2Algorithms = {
    sha224,
    sha256,
    sha384,
    sha512,
    sha512_224,
    sha512_256,
  };

  const sha3Algorithms = {
    sha3_224,
    sha3_256,
    sha3_384,
    sha3_512,

    keccak_224,
    keccak_256,
    keccak_384,
    keccak_512,

    shake128,
    shake256,
  };

  const blakeAlgorithms = {
    blake2b,
    blake2s,
    blake3,
  };

  const legacyAlgorithms = {
    md5,
    sha1,
    ripemd160,
  };

  /*
   * CURVES
   */
  testCurves(
    curveAlgorithms,
    bytesToHex
  );

  testCurvePoints(
    secp256k1,
    bytesToHex
  );

  /*
   * SIGNATURES
   */
  testSignatures(
    signatureAlgorithms,
    bytesToHex
  );

  testRecoverableSignature(
    secp256k1,
    bytesToHex
  );

  testPrehashedSignature(
    secp256k1,
    keccak_256,
    bytesToHex
  );

  testBlsSignatures(
    bls12_381
  );

  /*
   * HASHES
   */
  testSha2(
    sha2Algorithms,
    bytesToHex
  );

  testSha3(
    sha3Algorithms,
    bytesToHex
  );

  testBlake(
    blakeAlgorithms,
    bytesToHex
  );

  testLegacyHashes(
    legacyAlgorithms,
    bytesToHex
  );

  testStreamingHash(
    sha256,
    bytesToHex
  );

  section(
    'All Noble primitive tests passed'
  );
}

main().catch(
  (error) => {
    console.error(
      '\nNoble example failed:'
    );

    console.error(error);

    process.exitCode = 1;
  }
);
