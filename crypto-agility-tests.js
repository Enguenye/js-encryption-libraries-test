/**
 * crypto-agility-tests.js
 *
 * Focused tests that verify:
 *
 *   1. Tamper-rejection  – modified messages / signatures are rejected
 *   2. Algorithm agility – versioned hash/signature selection works correctly
 *   3. Unknown-algorithm guard – unrecognised algorithm identifiers are rejected
 *   4. Compatibility     – existing (classical) verifiers still accept
 *                          classically-signed data after any future migration
 *
 * Run:
 *
 *   node crypto-agility-tests.js
 *
 * This file uses dynamic import() because @noble/curves v2 is ESM.
 */

'use strict';

const assert = require('node:assert/strict');

/* ═══════════════════════════════════════════════════════════════════════════
 * HELPERS
 * ═══════════════════════════════════════════════════════════════════════════ */

function section(title) {
  console.log(`\n${'─'.repeat(72)}`);
  console.log(title);
  console.log('─'.repeat(72));
}

function pass(label) {
  console.log(`  ✓  ${label}`);
}

function fail(label, error) {
  console.error(`  ✗  ${label}`);
  throw error;
}

const encoder = new TextEncoder();

const MESSAGE         = encoder.encode('The British are coming!');
const MODIFIED_MESSAGE = encoder.encode('The British are NOT coming!');

/* ═══════════════════════════════════════════════════════════════════════════
 * 1. Tamper-rejection for ECDSA signatures (P-256)
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * Verifies that a valid signature is accepted and a signature over a
 * modified message is rejected.  This exercises the same path that
 * noble-primitives.js exercises, but as an assertion rather than a
 * console print.
 */
async function testEcdsaTamperRejection(p256) {
  section('1. ECDSA P-256 tamper-rejection');

  const { secretKey, publicKey } = p256.keygen();

  const signature = p256.sign(MESSAGE, secretKey);

  // Valid message → accept
  const validResult = p256.verify(signature, MESSAGE, publicKey);
  assert.equal(validResult, true, 'Valid ECDSA signature must be accepted');
  pass('Valid signature accepted');

  // Modified message → reject
  const invalidResult = p256.verify(signature, MODIFIED_MESSAGE, publicKey);
  assert.equal(invalidResult, false, 'Signature over modified message must be rejected');
  pass('Modified message rejected');

  // Zeroed signature bytes → reject
  const zeroSignature = new Uint8Array(signature.length).fill(0);
  let zeroAccepted = false;

  try {
    zeroAccepted = p256.verify(zeroSignature, MESSAGE, publicKey);
  } catch {
    // Some implementations throw on a structurally invalid signature – both
    // throwing and returning false are correct.
    zeroAccepted = false;
  }

  assert.equal(zeroAccepted, false, 'All-zero signature must not be accepted');
  pass('All-zero signature rejected');
}

/* ═══════════════════════════════════════════════════════════════════════════
 * 2. Tamper-rejection for Ed25519 signatures
 * ═══════════════════════════════════════════════════════════════════════════ */
async function testEd25519TamperRejection(ed25519) {
  section('2. Ed25519 tamper-rejection');

  const { secretKey, publicKey } = ed25519.keygen();

  const signature = ed25519.sign(MESSAGE, secretKey);

  assert.equal(
    ed25519.verify(signature, MESSAGE, publicKey),
    true,
    'Valid Ed25519 signature must be accepted'
  );
  pass('Valid signature accepted');

  assert.equal(
    ed25519.verify(signature, MODIFIED_MESSAGE, publicKey),
    false,
    'Ed25519 signature over modified message must be rejected'
  );
  pass('Modified message rejected');

  // Flip the last byte of the signature
  const flippedSignature = new Uint8Array(signature);
  flippedSignature[flippedSignature.length - 1] ^= 0xff;

  let flippedAccepted = false;

  try {
    flippedAccepted = ed25519.verify(
      flippedSignature,
      MESSAGE,
      publicKey
    );
  } catch {
    flippedAccepted = false;
  }

  assert.equal(flippedAccepted, false, 'Bit-flipped signature must not be accepted');
  pass('Bit-flipped signature rejected');
}

/* ═══════════════════════════════════════════════════════════════════════════
 * 3. Algorithm-agility helper
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * Demonstrates a versioned signature dispatch table.  Applications that
 * need to support multiple signature algorithms (e.g. during a migration
 * from ECDSA to ML-DSA) should select the algorithm from a trusted header
 * rather than from untrusted data.
 *
 * The guard at the top of `signWith` and `verifyWith` enforces an allowlist,
 * which is the critical protection against algorithm-confusion attacks.
 */

/** @type {Record<string, unknown>} – populated at runtime */
const SUPPORTED_ALGORITHMS = {};

function registerAlgorithm(name, impl) {
  SUPPORTED_ALGORITHMS[name] = impl;
}

/**
 * Sign `message` using an algorithm chosen from the allowlist.
 *
 * @param {string}     algorithmId  - trusted (server-controlled) identifier
 * @param {Uint8Array} message
 * @param {Uint8Array} secretKey
 * @returns {{ algorithmId: string, signature: Uint8Array }}
 */
function signWith(algorithmId, message, secretKey) {
  if (!Object.hasOwn(SUPPORTED_ALGORITHMS, algorithmId)) {
    throw new Error(
      `signWith: unknown or disallowed algorithm "${algorithmId}"`
    );
  }

  const impl = SUPPORTED_ALGORITHMS[algorithmId];
  const signature = impl.sign(message, secretKey);

  return { algorithmId, signature };
}

/**
 * Verify a signed envelope produced by `signWith`.
 *
 * @param {{ algorithmId: string, signature: Uint8Array }} envelope
 * @param {Uint8Array} message
 * @param {Uint8Array} publicKey
 * @returns {boolean}
 */
function verifyWith(envelope, message, publicKey) {
  const { algorithmId, signature } = envelope;

  if (!Object.hasOwn(SUPPORTED_ALGORITHMS, algorithmId)) {
    throw new Error(
      `verifyWith: unknown or disallowed algorithm "${algorithmId}"`
    );
  }

  const impl = SUPPORTED_ALGORITHMS[algorithmId];
  return impl.verify(signature, message, publicKey);
}

async function testAlgorithmAgility(p256, p384, ed25519) {
  section('3. Algorithm-agility dispatch');

  registerAlgorithm('ECDSA-P256', p256);
  registerAlgorithm('ECDSA-P384', p384);
  registerAlgorithm('Ed25519',    ed25519);

  for (const algorithmId of ['ECDSA-P256', 'ECDSA-P384', 'Ed25519']) {
    const impl = SUPPORTED_ALGORITHMS[algorithmId];
    const { secretKey, publicKey } = impl.keygen();

    const envelope = signWith(algorithmId, MESSAGE, secretKey);

    assert.equal(envelope.algorithmId, algorithmId);

    const valid = verifyWith(envelope, MESSAGE, publicKey);
    assert.equal(valid, true, `${algorithmId}: valid signature must be accepted`);
    pass(`${algorithmId}: valid signature accepted`);

    const invalid = verifyWith(envelope, MODIFIED_MESSAGE, publicKey);
    assert.equal(invalid, false, `${algorithmId}: tampered message must be rejected`);
    pass(`${algorithmId}: tampered message rejected`);
  }
}

/* ═══════════════════════════════════════════════════════════════════════════
 * 4. Unknown-algorithm guard
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * Verifies that the algorithm-agility dispatch table rejects identifiers
 * that are not in the allowlist.  This prevents an attacker from supplying
 * a crafted algorithm name in an untrusted token header.
 */
async function testUnknownAlgorithmGuard() {
  section('4. Unknown-algorithm rejection');

  const unknownIds = [
    'HMAC-SHA-256',    // MAC, not a signature – wrong category
    'MD5',             // broken hash – never a valid signature algorithm
    '',                // empty string
    'ml-dsa-65',       // correct PQC algorithm but not yet registered (lowercase variant)
    '../../etc/passwd',// path-traversal attempt
    null,              // wrong type
    undefined,         // wrong type
    42,                // wrong type
  ];

  for (const id of unknownIds) {
    // signWith
    let threw = false;

    try {
      signWith(id, MESSAGE, new Uint8Array(32));
    } catch (err) {
      threw = true;
    }

    assert.equal(threw, true, `signWith("${id}") must throw for unknown algorithm`);
    pass(`signWith("${id}") threw`);

    // verifyWith
    threw = false;

    try {
      verifyWith(
        { algorithmId: id, signature: new Uint8Array(64) },
        MESSAGE,
        new Uint8Array(32)
      );
    } catch (err) {
      threw = true;
    }

    assert.equal(threw, true, `verifyWith("${id}") must throw for unknown algorithm`);
    pass(`verifyWith("${id}") threw`);
  }
}

/* ═══════════════════════════════════════════════════════════════════════════
 * 5. ECDH shared-secret consistency (classical compatibility)
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * Verifies that the ECDH construction used in noble-primitives.js produces
 * matching shared secrets for both parties and that swapping keys produces
 * a different secret.
 */
async function testEcdhConsistency(curve, curveName) {
  section(`5. ECDH consistency – ${curveName}`);

  const alice = curve.keygen();
  const bob   = curve.keygen();
  const eve   = curve.keygen();

  const aliceSecret = curve.getSharedSecret(alice.secretKey, bob.publicKey);
  const bobSecret   = curve.getSharedSecret(bob.secretKey,   alice.publicKey);

  // Alice and Bob should derive the same secret
  assert.deepEqual(
    Buffer.from(aliceSecret).toString('hex'),
    Buffer.from(bobSecret).toString('hex'),
    `${curveName}: Alice and Bob must derive the same shared secret`
  );
  pass('Alice and Bob derive the same secret');

  // Eve's secret with Alice should differ from Alice's secret with Bob
  const eveSecret = curve.getSharedSecret(eve.secretKey, alice.publicKey);

  assert.notEqual(
    Buffer.from(aliceSecret).toString('hex'),
    Buffer.from(eveSecret).toString('hex'),
    `${curveName}: Alice-Bob secret must differ from Eve-Alice secret`
  );
  pass('Eve derives a different secret');
}

/* ═══════════════════════════════════════════════════════════════════════════
 * 6. SHA-1 deprecation guard
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * Verifies that SHA-1 and MD5 are labelled as legacy in any algorithm
 * registry used by the application.  An allowlist-based hash registry
 * should refuse to use SHA-1/MD5 for new hashing operations.
 *
 * This test shows the guard pattern rather than enforcing a ban on the
 * demonstration file (which intentionally exercises SHA-1 as a library
 * survey).
 */

const HASH_ALLOWLIST = new Set([
  'sha256',
  'sha384',
  'sha512',
  'sha3-256',
  'sha3-384',
  'sha3-512',
  'shake128',
  'shake256',
  'blake2b',
  'blake2s',
  'blake3',
]);

function safeHash(algorithmId, hashFunctions, message) {
  const normalised = algorithmId.toLowerCase().replace(/-/g, '').replace('_', '');
  const key = normalised
    .replace('sha256',    'sha256')
    .replace('sha384',    'sha384')
    .replace('sha512',    'sha512')
    .replace('sha3256',   'sha3-256')
    .replace('sha3384',   'sha3-384')
    .replace('sha3512',   'sha3-512')
    .replace('shake128',  'shake128')
    .replace('shake256',  'shake256')
    .replace('blake2b',   'blake2b')
    .replace('blake2s',   'blake2s')
    .replace('blake3',    'blake3');

  if (!HASH_ALLOWLIST.has(key)) {
    throw new Error(
      `safeHash: algorithm "${algorithmId}" is not in the hash allowlist. ` +
      'Use SHA-256 or stronger.'
    );
  }

  if (!Object.hasOwn(hashFunctions, algorithmId)) {
    throw new Error(`safeHash: no implementation registered for "${algorithmId}"`);
  }

  return hashFunctions[algorithmId](message);
}

async function testHashAllowlist(sha256, sha1, bytesToHex) {
  section('6. Hash allowlist (SHA-1 / MD5 deprecation guard)');

  // sha256 is allowed
  const digest = safeHash('sha256', { sha256 }, MESSAGE);
  assert.ok(digest instanceof Uint8Array && digest.length === 32);
  pass('SHA-256 accepted by hash allowlist');

  // sha1 is NOT on the allowlist
  let threw = false;

  try {
    safeHash('sha1', { sha1 }, MESSAGE);
  } catch (err) {
    threw = true;
  }

  assert.equal(threw, true, 'SHA-1 must be rejected by the hash allowlist');
  pass('SHA-1 rejected by hash allowlist');

  // md5 is NOT on the allowlist
  threw = false;

  try {
    safeHash('md5', { md5: sha1 /* stub */ }, MESSAGE);
  } catch (err) {
    threw = true;
  }

  assert.equal(threw, true, 'MD5 must be rejected by the hash allowlist');
  pass('MD5 rejected by hash allowlist');
}

/* ═══════════════════════════════════════════════════════════════════════════
 * 7. Cross-algorithm signature non-interoperability
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * A signature produced by one algorithm must not validate under a different
 * algorithm's verifier, even when the key materials happen to be the same
 * byte length.
 */
async function testCrossAlgorithmIsolation(p256, ed25519) {
  section('7. Cross-algorithm signature isolation');

  // Sign with P-256
  const p256Keys = p256.keygen();
  const p256Sig  = p256.sign(MESSAGE, p256Keys.secretKey);

  // ed25519 key pair (independent)
  const edKeys = ed25519.keygen();

  // Try to verify the P-256 signature with the ed25519 verifier – must fail
  let accepted = false;

  try {
    // We use the ed25519 public key (different length, different structure),
    // so this should either throw or return false.
    accepted = ed25519.verify(p256Sig, MESSAGE, edKeys.publicKey);
  } catch {
    accepted = false;
  }

  assert.equal(
    accepted,
    false,
    'P-256 signature must not verify under Ed25519 verifier'
  );
  pass('P-256 signature rejected by Ed25519 verifier');

  // Sign with ed25519
  const edSig = ed25519.sign(MESSAGE, edKeys.secretKey);

  // Try to verify the ed25519 signature with the P-256 verifier – must fail
  accepted = false;

  try {
    accepted = p256.verify(edSig, MESSAGE, p256Keys.publicKey);
  } catch {
    accepted = false;
  }

  assert.equal(
    accepted,
    false,
    'Ed25519 signature must not verify under P-256 verifier'
  );
  pass('Ed25519 signature rejected by P-256 verifier');
}

/* ═══════════════════════════════════════════════════════════════════════════
 * 8. JOSE ML-DSA-65 tamper-rejection
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * Verifies that jose's ML-DSA-65 implementation rejects a JWS whose
 * signature byte has been altered.  This exercises the same tamper-rejection
 * path demonstrated in Section 20 of jose-all-examples.js but as an
 * assertion.
 *
 * Requires the `jose` package and a Node.js version with ML-DSA support.
 * The test is skipped gracefully if `jose` is not installed.
 */
async function testJoseMlDsaTamperRejection() {
  section('8. JOSE ML-DSA-65 tamper-rejection');

  let jose;

  try {
    jose = await import('jose');
  } catch {
    console.log('  (skipped – `jose` package not available)');
    return;
  }

  const {
    CompactSign,
    compactVerify,
    generateKeyPair,
    errors: joseErrors,
  } = jose;

  const ALGORITHM = 'ML-DSA-65';
  const message = encoder.encode('Post-quantum tamper test');

  let keyPair;

  try {
    keyPair = await generateKeyPair(ALGORITHM);
  } catch {
    console.log('  (skipped – ML-DSA-65 not supported by this Node.js version)');
    return;
  }

  const jws = await new CompactSign(message)
    .setProtectedHeader({ alg: ALGORITHM })
    .sign(keyPair.privateKey);

  // Valid JWS must verify
  const result = await compactVerify(jws, keyPair.publicKey);
  assert.deepEqual(
    Buffer.from(result.payload),
    Buffer.from(message),
    'ML-DSA-65: valid JWS payload must round-trip correctly'
  );
  pass('ML-DSA-65: valid JWS verified');

  // Tamper with the last byte of the signature portion
  const parts = jws.split('.');
  const sig   = parts[2];
  const last  = sig.at(-1) === 'A' ? 'B' : 'A';
  const tampered = `${parts[0]}.${parts[1]}.${sig.slice(0, -1)}${last}`;

  let caughtError = false;

  try {
    await compactVerify(tampered, keyPair.publicKey);
  } catch (err) {
    if (err instanceof joseErrors.JOSEError) {
      caughtError = true;
    } else {
      throw err;
    }
  }

  assert.equal(caughtError, true, 'ML-DSA-65: tampered JWS must throw a JOSEError');
  pass('ML-DSA-65: tampered JWS rejected');
}

/* ═══════════════════════════════════════════════════════════════════════════
 * MAIN
 * ═══════════════════════════════════════════════════════════════════════════ */

async function main() {
  const {
    p256,
    p384,
  } = await import('@noble/curves/nist.js');

  const {
    ed25519,
    x25519,
  } = await import('@noble/curves/ed25519.js');

  const {
    sha256,
    sha1,
  } = await import('@noble/hashes/legacy.js').catch(async () => {
    // sha1 may live in legacy.js or sha1.js depending on the version
    const sha2 = await import('@noble/hashes/sha2.js');
    return { sha256: sha2.sha256, sha1: null };
  });

  const { bytesToHex } = await import('@noble/hashes/utils.js');

  // 1. Tamper-rejection – ECDSA P-256
  await testEcdsaTamperRejection(p256);

  // 2. Tamper-rejection – Ed25519
  await testEd25519TamperRejection(ed25519);

  // 3. Algorithm-agility dispatch
  await testAlgorithmAgility(p256, p384, ed25519);

  // 4. Unknown-algorithm rejection
  await testUnknownAlgorithmGuard();

  // 5. ECDH consistency – X25519 (the preferred classical KEM)
  await testEcdhConsistency(x25519, 'X25519');

  // 5b. ECDH consistency – P-256 (retained for interop)
  await testEcdhConsistency(p256, 'P-256');

  // 6. Hash allowlist guard
  if (sha1) {
    const { sha256: sha256main } = await import('@noble/hashes/sha2.js');
    await testHashAllowlist(sha256main, sha1, bytesToHex);
  } else {
    console.log('\n  (Hash allowlist test skipped – sha1 not available in this install)');
  }

  // 7. Cross-algorithm isolation
  await testCrossAlgorithmIsolation(p256, ed25519);

  // 8. JOSE ML-DSA-65 tamper-rejection (gracefully skipped if jose absent)
  await testJoseMlDsaTamperRejection();

  console.log(`\n${'═'.repeat(72)}`);
  console.log('All crypto-agility tests passed');
  console.log('═'.repeat(72));
}

main().catch((error) => {
  console.error('\ncrypto-agility-tests.js FAILED:');
  console.error(error);
  process.exitCode = 1;
});
