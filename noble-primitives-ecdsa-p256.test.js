/**
 * noble-primitives-ecdsa-p256.test.js
 *
 * Focused tests for the AI_NOBLE_ECDSA_P256_SIGN finding
 * (assetId: 29d6a588-f01b-4630-a494-af9d4abc0856).
 *
 * These tests cover:
 *
 *   1. ECDSA P-256 — valid sign / verify (baseline behaviour)
 *   2. ECDSA P-256 — tampered message is rejected
 *   3. ECDSA P-256 — wrong public key is rejected
 *   4. Ed25519 — preferred classical alternative: valid sign / verify
 *   5. Ed25519 — tampered message is rejected
 *   6. Ed25519 — wrong public key is rejected
 *   7. Algorithm-agility guard — a P-256 signature is not accepted by Ed25519
 *
 * Run:
 *
 *   node --test noble-primitives-ecdsa-p256.test.js
 *
 * Requirements:
 *
 *   npm install @noble/curves
 *   Node.js >= 18 (node:test built-in)
 *
 * PQC STATUS NOTE:
 *
 *   Both ECDSA P-256 and Ed25519 are classical algorithms only.
 *   Neither provides post-quantum security.
 *   For post-quantum signatures use ML-DSA-65 via the `jose` library
 *   (see jose-all-examples.js).
 */

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const MESSAGE = new TextEncoder().encode(
  'The British are coming!'
);

const MODIFIED_MESSAGE = new TextEncoder().encode(
  'The British are not coming!'
);

/* ========================================================================== */
/* Helpers                                                                     */
/* ========================================================================== */

/**
 * Load the @noble/curves ESM package.
 *
 * Noble v2 is ESM-only; dynamic import() lets this file stay CommonJS.
 */
async function loadCurves() {
  const { p256 } = await import('@noble/curves/nist.js');
  const { ed25519 } = await import('@noble/curves/ed25519.js');
  return { p256, ed25519 };
}

/* ========================================================================== */
/* Tests                                                                       */
/* ========================================================================== */

test(
  'ECDSA P-256: valid signature verifies (AI_NOBLE_ECDSA_P256_SIGN baseline)',
  async () => {
    const { p256 } = await loadCurves();

    const { secretKey, publicKey } = p256.keygen();
    const signature = p256.sign(MESSAGE, secretKey);

    const valid = p256.verify(signature, MESSAGE, publicKey);

    assert.equal(
      valid,
      true,
      'A freshly created ECDSA P-256 signature must verify against its own public key'
    );
  }
);

test(
  'ECDSA P-256: tampered message is rejected (AI_NOBLE_ECDSA_P256_SIGN tamper-rejection)',
  async () => {
    const { p256 } = await loadCurves();

    const { secretKey, publicKey } = p256.keygen();
    const signature = p256.sign(MESSAGE, secretKey);

    /*
     * Verifying the ORIGINAL signature against a DIFFERENT message
     * must return false — not throw.
     */
    const tamperedValid = p256.verify(
      signature,
      MODIFIED_MESSAGE,
      publicKey
    );

    assert.equal(
      tamperedValid,
      false,
      'ECDSA P-256 must reject a signature presented with a modified message'
    );
  }
);

test(
  'ECDSA P-256: wrong public key is rejected',
  async () => {
    const { p256 } = await loadCurves();

    const signer = p256.keygen();
    const unrelated = p256.keygen();

    const signature = p256.sign(MESSAGE, signer.secretKey);

    /*
     * Verifying with an unrelated public key must return false.
     */
    const wrongKeyValid = p256.verify(
      signature,
      MESSAGE,
      unrelated.publicKey
    );

    assert.equal(
      wrongKeyValid,
      false,
      'ECDSA P-256 must reject a signature verified against an unrelated public key'
    );
  }
);

test(
  'Ed25519: valid signature verifies (preferred classical alternative to ECDSA P-256)',
  async () => {
    const { ed25519 } = await loadCurves();

    const { secretKey, publicKey } = ed25519.keygen();
    const signature = ed25519.sign(MESSAGE, secretKey);

    const valid = ed25519.verify(signature, MESSAGE, publicKey);

    assert.equal(
      valid,
      true,
      'An Ed25519 signature must verify against its own public key'
    );
  }
);

test(
  'Ed25519: tampered message is rejected',
  async () => {
    const { ed25519 } = await loadCurves();

    const { secretKey, publicKey } = ed25519.keygen();
    const signature = ed25519.sign(MESSAGE, secretKey);

    const tamperedValid = ed25519.verify(
      signature,
      MODIFIED_MESSAGE,
      publicKey
    );

    assert.equal(
      tamperedValid,
      false,
      'Ed25519 must reject a signature presented with a modified message'
    );
  }
);

test(
  'Ed25519: wrong public key is rejected',
  async () => {
    const { ed25519 } = await loadCurves();

    const signer = ed25519.keygen();
    const unrelated = ed25519.keygen();

    const signature = ed25519.sign(MESSAGE, signer.secretKey);

    const wrongKeyValid = ed25519.verify(
      signature,
      MESSAGE,
      unrelated.publicKey
    );

    assert.equal(
      wrongKeyValid,
      false,
      'Ed25519 must reject a signature verified against an unrelated public key'
    );
  }
);

test(
  'Algorithm-agility guard: P-256 signature bytes are not silently accepted by Ed25519 verify',
  async () => {
    const { p256, ed25519 } = await loadCurves();

    /*
     * Generate a valid P-256 signature.
     */
    const p256Keys = p256.keygen();
    const p256Sig = p256.sign(MESSAGE, p256Keys.secretKey);

    /*
     * Generate an unrelated Ed25519 key pair.
     */
    const ed25519Keys = ed25519.keygen();

    /*
     * Passing ECDSA P-256 signature bytes to ed25519.verify() with an
     * Ed25519 public key should NOT return true.  It may throw or return
     * false; either outcome is acceptable as long as the bytes are not
     * silently accepted.
     */
    let crossAlgorithmResult;

    try {
      crossAlgorithmResult = ed25519.verify(
        p256Sig,
        MESSAGE,
        ed25519Keys.publicKey
      );
    } catch {
      /*
       * A thrown error is an acceptable rejection.
       */
      crossAlgorithmResult = false;
    }

    assert.equal(
      crossAlgorithmResult,
      false,
      'Ed25519 verify must not silently accept a P-256 ECDSA signature'
    );
  }
);
