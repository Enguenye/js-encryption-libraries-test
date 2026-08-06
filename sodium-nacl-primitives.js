/**
 * sodium-nacl-primitives.js
 *
 * Demonstrates Sodium/NaCl primitives using:
 *
 * 1. secretbox
 *    - crypto_secretbox_easy
 *    - crypto_secretbox_open_easy
 *    - crypto_secretbox_detached
 *    - crypto_secretbox_open_detached
 *
 * 2. box
 *    - crypto_box_easy
 *    - crypto_box_open_easy
 *    - crypto_box_detached
 *    - crypto_box_open_detached
 *    - crypto_box_beforenm
 *    - crypto_box_easy_afternm
 *    - crypto_box_open_easy_afternm
 *    - crypto_box_seal
 *    - crypto_box_seal_open
 *
 * 3. signatures
 *    - crypto_sign
 *    - crypto_sign_open
 *    - crypto_sign_detached
 *    - crypto_sign_verify_detached
 *    - Multipart/streaming signatures
 *
 * 4. hashing
 *    - BLAKE2b generic hashing
 *    - Keyed BLAKE2b
 *    - Streaming BLAKE2b
 *    - SHA-256
 *    - SHA-512
 *    - Streaming SHA-256
 *    - Streaming SHA-512
 *    - SHA3-256 and SHA3-512 when available
 *    - SipHash short hashing
 *
 * 5. password hashing
 *    - crypto_pwhash_str
 *    - crypto_pwhash_str_verify
 *    - crypto_pwhash_str_needs_rehash
 *    - Raw Argon2id key derivation
 *    - Raw Argon2i key derivation
 *    - Legacy scrypt password hashing when available
 *
 * Install:
 *
 *   npm install libsodium-wrappers-sumo
 *
 * Run:
 *
 *   node sodium-nacl-primitives.js
 */

'use strict';

const assert = require('node:assert/strict');
const sodium = require('libsodium-wrappers-sumo');

const MESSAGE = 'The British are coming!';
const MODIFIED_MESSAGE = 'The British are not coming!';

const PASSWORD = 'correct horse battery staple';
const WRONG_PASSWORD = 'incorrect password';

/**
 * Print a section heading.
 */
function section(title) {
  console.log(`\n${'='.repeat(72)}`);
  console.log(title);
  console.log('='.repeat(72));
}

/**
 * Display only the beginning of binary output.
 */
function preview(value, bytes = 16) {
  return (
    sodium.to_hex(
      value.slice(0, bytes)
    ) + '...'
  );
}

/**
 * Convert decrypted binary data to UTF-8.
 */
function toText(value) {
  return sodium.to_string(value);
}

/**
 * Compare two binary values in constant time.
 */
function equalBytes(first, second) {
  return sodium.memcmp(first, second);
}

/* ========================================================================== */
/* 1. SECRETBOX                                                               */
/* ========================================================================== */

/**
 * Secretbox provides authenticated symmetric encryption.
 *
 * Both parties use the same secret key.
 */
function testSecretbox() {
  section('1. Secretbox');

  const key =
    sodium.crypto_secretbox_keygen();

  /*
   * A nonce must not be reused with the same key.
   */
  const nonce = sodium.randombytes_buf(
    sodium.crypto_secretbox_NONCEBYTES
  );

  /*
   * Combined mode:
   *
   * The authentication tag and encrypted message
   * are returned together.
   */
  const ciphertext =
    sodium.crypto_secretbox_easy(
      MESSAGE,
      nonce,
      key
    );

  const decrypted =
    sodium.crypto_secretbox_open_easy(
      ciphertext,
      nonce,
      key
    );

  assert.equal(
    toText(decrypted),
    MESSAGE
  );

  console.log('Combined ciphertext:');
  console.log(preview(ciphertext));

  console.log(
    'Decrypted:',
    toText(decrypted)
  );

  /*
   * Detached mode:
   *
   * The ciphertext and authentication tag
   * are returned separately.
   */
  const detachedNonce =
    sodium.randombytes_buf(
      sodium.crypto_secretbox_NONCEBYTES
    );

  const {
    cipher,
    mac,
  } = sodium.crypto_secretbox_detached(
    MESSAGE,
    detachedNonce,
    key
  );

  const detachedDecrypted =
    sodium.crypto_secretbox_open_detached(
      cipher,
      mac,
      detachedNonce,
      key
    );

  assert.equal(
    toText(detachedDecrypted),
    MESSAGE
  );

  console.log('\nDetached ciphertext:');
  console.log(preview(cipher));

  console.log(
    'Authentication tag:',
    sodium.to_hex(mac)
  );

  console.log(
    'Detached decrypted:',
    toText(detachedDecrypted)
  );
}

/* ========================================================================== */
/* 2. BOX                                                                     */
/* ========================================================================== */

/**
 * Box provides authenticated public-key encryption.
 *
 * Alice encrypts using:
 *
 * - Bob's public key
 * - Alice's private key
 *
 * Bob decrypts using:
 *
 * - Alice's public key
 * - Bob's private key
 */
function testBox() {
  section('2. Box');

  const alice =
    sodium.crypto_box_keypair();

  const bob =
    sodium.crypto_box_keypair();

  console.log(
    'Alice key type:',
    alice.keyType
  );

  console.log(
    'Bob key type:',
    bob.keyType
  );

  /*
   * Combined box mode.
   */
  const nonce = sodium.randombytes_buf(
    sodium.crypto_box_NONCEBYTES
  );

  const ciphertext =
    sodium.crypto_box_easy(
      MESSAGE,
      nonce,
      bob.publicKey,
      alice.privateKey
    );

  const decrypted =
    sodium.crypto_box_open_easy(
      ciphertext,
      nonce,
      alice.publicKey,
      bob.privateKey
    );

  assert.equal(
    toText(decrypted),
    MESSAGE
  );

  console.log('\nCombined ciphertext:');
  console.log(preview(ciphertext));

  console.log(
    'Decrypted:',
    toText(decrypted)
  );

  /*
   * Detached box mode.
   */
  const detachedNonce =
    sodium.randombytes_buf(
      sodium.crypto_box_NONCEBYTES
    );

  const {
    ciphertext: detachedCiphertext,
    mac,
  } = sodium.crypto_box_detached(
    MESSAGE,
    detachedNonce,
    bob.publicKey,
    alice.privateKey
  );

  const detachedDecrypted =
    sodium.crypto_box_open_detached(
      detachedCiphertext,
      mac,
      detachedNonce,
      alice.publicKey,
      bob.privateKey
    );

  assert.equal(
    toText(detachedDecrypted),
    MESSAGE
  );

  console.log('\nDetached ciphertext:');
  console.log(
    preview(detachedCiphertext)
  );

  console.log(
    'Authentication tag:',
    sodium.to_hex(mac)
  );

  console.log(
    'Detached decrypted:',
    toText(detachedDecrypted)
  );

  /*
   * Precomputed shared key.
   *
   * Useful when Alice and Bob exchange many
   * messages using the same key pairs.
   */
  const aliceSharedKey =
    sodium.crypto_box_beforenm(
      bob.publicKey,
      alice.privateKey
    );

  const bobSharedKey =
    sodium.crypto_box_beforenm(
      alice.publicKey,
      bob.privateKey
    );

  assert.equal(
    equalBytes(
      aliceSharedKey,
      bobSharedKey
    ),
    true
  );

  const precomputedNonce =
    sodium.randombytes_buf(
      sodium.crypto_box_NONCEBYTES
    );

  const precomputedCiphertext =
    sodium.crypto_box_easy_afternm(
      MESSAGE,
      precomputedNonce,
      aliceSharedKey
    );

  const precomputedDecrypted =
    sodium.crypto_box_open_easy_afternm(
      precomputedCiphertext,
      precomputedNonce,
      bobSharedKey
    );

  assert.equal(
    toText(precomputedDecrypted),
    MESSAGE
  );

  console.log(
    '\nPrecomputed keys match:',
    equalBytes(
      aliceSharedKey,
      bobSharedKey
    )
  );

  console.log(
    'Precomputed decrypted:',
    toText(precomputedDecrypted)
  );

  /*
   * Sealed box.
   *
   * The sender only needs Bob's public key.
   * Bob decrypts using his full key pair.
   *
   * The recipient cannot identify the sender
   * from a sealed box.
   */
  const sealedCiphertext =
    sodium.crypto_box_seal(
      MESSAGE,
      bob.publicKey
    );

  const sealedDecrypted =
    sodium.crypto_box_seal_open(
      sealedCiphertext,
      bob.publicKey,
      bob.privateKey
    );

  assert.equal(
    toText(sealedDecrypted),
    MESSAGE
  );

  console.log('\nSealed ciphertext:');
  console.log(
    preview(sealedCiphertext)
  );

  console.log(
    'Sealed box decrypted:',
    toText(sealedDecrypted)
  );
}

/* ========================================================================== */
/* 3. SIGNATURES                                                              */
/* ========================================================================== */

/**
 * Sodium signatures use Ed25519.
 */
function testSignatures() {
  section('3. Digital signatures');

  const keyPair =
    sodium.crypto_sign_keypair();

  console.log(
    'Signature key type:',
    keyPair.keyType
  );

  /*
   * Detached signature.
   *
   * The signature is stored separately
   * from the message.
   */
  const signature =
    sodium.crypto_sign_detached(
      MESSAGE,
      keyPair.privateKey
    );

  const valid =
    sodium.crypto_sign_verify_detached(
      signature,
      MESSAGE,
      keyPair.publicKey
    );

  const modifiedMessageValid =
    sodium.crypto_sign_verify_detached(
      signature,
      MODIFIED_MESSAGE,
      keyPair.publicKey
    );

  assert.equal(valid, true);
  assert.equal(
    modifiedMessageValid,
    false
  );

  console.log('Detached signature:');
  console.log(preview(signature));

  console.log(
    'Original message valid:',
    valid
  );

  console.log(
    'Modified message valid:',
    modifiedMessageValid
  );

  /*
   * Attached signature.
   *
   * crypto_sign() returns:
   *
   *   signature || message
   */
  const signedMessage =
    sodium.crypto_sign(
      MESSAGE,
      keyPair.privateKey
    );

  const openedMessage =
    sodium.crypto_sign_open(
      signedMessage,
      keyPair.publicKey
    );

  assert.equal(
    toText(openedMessage),
    MESSAGE
  );

  console.log('\nSigned message:');
  console.log(preview(signedMessage));

  console.log(
    'Opened message:',
    toText(openedMessage)
  );

  /*
   * Multipart or streaming signature.
   *
   * Ed25519ph is used internally for the
   * multipart signature API.
   */
  const signingState =
    sodium.crypto_sign_init();

  sodium.crypto_sign_update(
    signingState,
    'The British '
  );

  sodium.crypto_sign_update(
    signingState,
    'are coming!'
  );

  const multipartSignature =
    sodium.crypto_sign_final_create(
      signingState,
      keyPair.privateKey
    );

  const verificationState =
    sodium.crypto_sign_init();

  sodium.crypto_sign_update(
    verificationState,
    'The British '
  );

  sodium.crypto_sign_update(
    verificationState,
    'are coming!'
  );

  const multipartValid =
    sodium.crypto_sign_final_verify(
      verificationState,
      multipartSignature,
      keyPair.publicKey
    );

  assert.equal(
    multipartValid,
    true
  );

  console.log(
    '\nMultipart signature:',
    preview(multipartSignature)
  );

  console.log(
    'Multipart signature valid:',
    multipartValid
  );

  /*
   * Deterministic key-pair generation from a seed.
   */
  const seed = sodium.randombytes_buf(
    sodium.crypto_sign_SEEDBYTES
  );

  const seededKeyPairOne =
    sodium.crypto_sign_seed_keypair(
      seed
    );

  const seededKeyPairTwo =
    sodium.crypto_sign_seed_keypair(
      seed
    );

  assert.equal(
    equalBytes(
      seededKeyPairOne.publicKey,
      seededKeyPairTwo.publicKey
    ),
    true
  );

  console.log(
    'Seeded public keys match:',
    equalBytes(
      seededKeyPairOne.publicKey,
      seededKeyPairTwo.publicKey
    )
  );
}

/* ========================================================================== */
/* 4. HASHING                                                                 */
/* ========================================================================== */

/**
 * Test one-shot, keyed and streaming hashes.
 */
function testHashing() {
  section('4. Hashing');

  /*
   * BLAKE2b generic hash.
   *
   * The output size can be selected by
   * the application.
   */
  const blake2b256 =
    sodium.crypto_generichash(
      32,
      MESSAGE,
      null
    );

  const blake2b512 =
    sodium.crypto_generichash(
      64,
      MESSAGE,
      null
    );

  console.log('BLAKE2b-256:');
  console.log(
    sodium.to_hex(blake2b256)
  );

  console.log('\nBLAKE2b-512:');
  console.log(
    sodium.to_hex(blake2b512)
  );

  /*
   * Keyed BLAKE2b.
   *
   * A keyed generic hash can be used for
   * message authentication.
   */
  const blake2Key =
    sodium.crypto_generichash_keygen();

  const keyedBlake2 =
    sodium.crypto_generichash(
      32,
      MESSAGE,
      blake2Key
    );

  const repeatedKeyedBlake2 =
    sodium.crypto_generichash(
      32,
      MESSAGE,
      blake2Key
    );

  assert.equal(
    equalBytes(
      keyedBlake2,
      repeatedKeyedBlake2
    ),
    true
  );

  console.log('\nKeyed BLAKE2b-256:');
  console.log(
    sodium.to_hex(keyedBlake2)
  );

  /*
   * Streaming BLAKE2b.
   */
  const genericHashState =
    sodium.crypto_generichash_init(
      null,
      32
    );

  sodium.crypto_generichash_update(
    genericHashState,
    'The British '
  );

  sodium.crypto_generichash_update(
    genericHashState,
    'are coming!'
  );

  const streamingBlake2 =
    sodium.crypto_generichash_final(
      genericHashState,
      32
    );

  assert.equal(
    equalBytes(
      streamingBlake2,
      blake2b256
    ),
    true
  );

  console.log(
    '\nStreaming BLAKE2b equals one-shot:',
    equalBytes(
      streamingBlake2,
      blake2b256
    )
  );

  /*
   * SHA-256.
   */
  const sha256 =
    sodium.crypto_hash_sha256(
      MESSAGE
    );

  console.log('\nSHA-256:');
  console.log(
    sodium.to_hex(sha256)
  );

  /*
   * Streaming SHA-256.
   */
  const sha256State =
    sodium.crypto_hash_sha256_init();

  sodium.crypto_hash_sha256_update(
    sha256State,
    'The British '
  );

  sodium.crypto_hash_sha256_update(
    sha256State,
    'are coming!'
  );

  const streamingSha256 =
    sodium.crypto_hash_sha256_final(
      sha256State
    );

  assert.equal(
    equalBytes(
      sha256,
      streamingSha256
    ),
    true
  );

  console.log(
    'Streaming SHA-256 equals one-shot:',
    equalBytes(
      sha256,
      streamingSha256
    )
  );

  /*
   * SHA-512.
   */
  const sha512 =
    sodium.crypto_hash_sha512(
      MESSAGE
    );

  console.log('\nSHA-512:');
  console.log(
    sodium.to_hex(sha512)
  );

  /*
   * crypto_hash() is the default Sodium
   * hash function and currently produces SHA-512.
   */
  const defaultHash =
    sodium.crypto_hash(
      MESSAGE
    );

  assert.equal(
    equalBytes(
      defaultHash,
      sha512
    ),
    true
  );

  console.log(
    'crypto_hash equals SHA-512:',
    equalBytes(
      defaultHash,
      sha512
    )
  );

  /*
   * Streaming SHA-512.
   */
  const sha512State =
    sodium.crypto_hash_sha512_init();

  sodium.crypto_hash_sha512_update(
    sha512State,
    'The British '
  );

  sodium.crypto_hash_sha512_update(
    sha512State,
    'are coming!'
  );

  const streamingSha512 =
    sodium.crypto_hash_sha512_final(
      sha512State
    );

  assert.equal(
    equalBytes(
      sha512,
      streamingSha512
    ),
    true
  );

  console.log(
    'Streaming SHA-512 equals one-shot:',
    equalBytes(
      sha512,
      streamingSha512
    )
  );

  /*
   * Newer Sodium builds can expose SHA3.
   *
   * The checks keep this example compatible
   * with versions that do not include them.
   */
  if (
    typeof sodium.crypto_hash_sha3256 ===
    'function'
  ) {
    const sha3_256 =
      sodium.crypto_hash_sha3256(
        MESSAGE
      );

    console.log('\nSHA3-256:');
    console.log(
      sodium.to_hex(sha3_256)
    );
  }

  if (
    typeof sodium.crypto_hash_sha3512 ===
    'function'
  ) {
    const sha3_512 =
      sodium.crypto_hash_sha3512(
        MESSAGE
      );

    console.log('\nSHA3-512:');
    console.log(
      sodium.to_hex(sha3_512)
    );
  }

  /*
   * SipHash short hash.
   *
   * This is a keyed short-input hash, commonly
   * used for hash tables. It is not a replacement
   * for SHA-256 or a password-hashing function.
   */
  const shortHashKey =
    sodium.crypto_shorthash_keygen();

  const shortHash =
    sodium.crypto_shorthash(
      MESSAGE,
      shortHashKey
    );

  console.log('\nSipHash-2-4:');
  console.log(
    sodium.to_hex(shortHash)
  );

  if (
    typeof
      sodium.crypto_shorthash_siphashx24 ===
    'function'
  ) {
    const extendedShortHash =
      sodium.crypto_shorthash_siphashx24(
        MESSAGE,
        shortHashKey
      );

    console.log('\nSipHash-x-2-4:');
    console.log(
      sodium.to_hex(
        extendedShortHash
      )
    );
  }
}

/* ========================================================================== */
/* 5. PASSWORD HASHING                                                        */
/* ========================================================================== */

/**
 * Test password-storage and raw password
 * key-derivation functions.
 */
function testPasswordHashing() {
  section('5. Password hashing');

  const operationsLimit =
    sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE;

  const memoryLimit =
    sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE;

  /*
   * Password-storage string.
   *
   * The returned string includes:
   *
   * - Algorithm identifier
   * - Version
   * - Cost parameters
   * - Salt
   * - Password hash
   */
  const passwordHash =
    sodium.crypto_pwhash_str(
      PASSWORD,
      operationsLimit,
      memoryLimit
    );

  const correctPassword =
    sodium.crypto_pwhash_str_verify(
      passwordHash,
      PASSWORD
    );

  const incorrectPassword =
    sodium.crypto_pwhash_str_verify(
      passwordHash,
      WRONG_PASSWORD
    );

  assert.equal(
    correctPassword,
    true
  );

  assert.equal(
    incorrectPassword,
    false
  );

  console.log('Stored password hash:');
  console.log(passwordHash);

  console.log(
    '\nCorrect password:',
    correctPassword
  );

  console.log(
    'Incorrect password:',
    incorrectPassword
  );

  /*
   * Determine whether an existing password
   * hash should be recalculated using the
   * current parameters.
   */
  const needsRehash =
    sodium.crypto_pwhash_str_needs_rehash(
      passwordHash,
      operationsLimit,
      memoryLimit
    );

  console.log(
    'Needs rehash:',
    needsRehash
  );

  /*
   * A changed cost should indicate that
   * the stored password needs rehashing.
   */
  const higherOperationsLimit =
    Math.min(
      operationsLimit + 1,
      sodium.crypto_pwhash_OPSLIMIT_MAX
    );

  const needsHigherCostRehash =
    sodium.crypto_pwhash_str_needs_rehash(
      passwordHash,
      higherOperationsLimit,
      memoryLimit
    );

  console.log(
    'Needs rehash with changed cost:',
    needsHigherCostRehash
  );

  /*
   * Raw Argon2id password derivation.
   *
   * The salt and parameters must be stored
   * to reproduce the same output.
   */
  const salt = sodium.randombytes_buf(
    sodium.crypto_pwhash_SALTBYTES
  );

  const argon2idKey =
    sodium.crypto_pwhash(
      32,
      PASSWORD,
      salt,
      operationsLimit,
      memoryLimit,
      sodium.crypto_pwhash_ALG_ARGON2ID13
    );

  const repeatedArgon2idKey =
    sodium.crypto_pwhash(
      32,
      PASSWORD,
      salt,
      operationsLimit,
      memoryLimit,
      sodium.crypto_pwhash_ALG_ARGON2ID13
    );

  assert.equal(
    equalBytes(
      argon2idKey,
      repeatedArgon2idKey
    ),
    true
  );

  console.log('\nArgon2id salt:');
  console.log(
    sodium.to_hex(salt)
  );

  console.log('Argon2id derived value:');
  console.log(
    sodium.to_hex(argon2idKey)
  );

  console.log(
    'Argon2id values match:',
    equalBytes(
      argon2idKey,
      repeatedArgon2idKey
    )
  );

  /*
   * Raw Argon2i derivation.
   *
   * Argon2i requires at least three passes.
   */
  const argon2iOperationsLimit =
    Math.max(
      operationsLimit,
      3
    );

  const argon2iKey =
    sodium.crypto_pwhash(
      32,
      PASSWORD,
      salt,
      argon2iOperationsLimit,
      memoryLimit,
      sodium.crypto_pwhash_ALG_ARGON2I13
    );

  console.log('\nArgon2i derived value:');
  console.log(
    sodium.to_hex(argon2iKey)
  );

  /*
   * Legacy scrypt password-storage API.
   *
   * This API may not be exposed by every
   * libsodium.js build, so it is checked
   * before use.
   */
  if (
    typeof sodium
      .crypto_pwhash_scryptsalsa208sha256_str ===
      'function' &&
    typeof sodium
      .crypto_pwhash_scryptsalsa208sha256_str_verify ===
      'function'
  ) {
    const scryptOperationsLimit =
      sodium
        .crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_INTERACTIVE;

    const scryptMemoryLimit =
      sodium
        .crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_INTERACTIVE;

    const scryptHash =
      sodium
        .crypto_pwhash_scryptsalsa208sha256_str(
          PASSWORD,
          scryptOperationsLimit,
          scryptMemoryLimit
        );

    const scryptCorrect =
      sodium
        .crypto_pwhash_scryptsalsa208sha256_str_verify(
          scryptHash,
          PASSWORD
        );

    const scryptIncorrect =
      sodium
        .crypto_pwhash_scryptsalsa208sha256_str_verify(
          scryptHash,
          WRONG_PASSWORD
        );

    assert.equal(
      scryptCorrect,
      true
    );

    assert.equal(
      scryptIncorrect,
      false
    );

    console.log(
      '\nLegacy scrypt password hash:'
    );

    console.log(scryptHash);

    console.log(
      'Correct password:',
      scryptCorrect
    );

    console.log(
      'Incorrect password:',
      scryptIncorrect
    );
  } else {
    console.log(
      '\nLegacy scrypt API is not available in this build.'
    );
  }

  /*
   * Remove password-derived material from the
   * JavaScript-managed Uint8Array buffers.
   */
  sodium.memzero(argon2idKey);
  sodium.memzero(
    repeatedArgon2idKey
  );
  sodium.memzero(argon2iKey);
}

/* ========================================================================== */
/* MAIN                                                                       */
/* ========================================================================== */

async function main() {
  /*
   * Sodium functions and constants are added
   * after this promise resolves.
   */
  await sodium.ready;

  console.log(
    'Sodium version:',
    sodium.SODIUM_VERSION_STRING
  );

  testSecretbox();
  testBox();
  testSignatures();
  testHashing();
  testPasswordHashing();

  section(
    'All Sodium/NaCl tests passed'
  );
}

main().catch((error) => {
  console.error(
    '\nSodium/NaCl example failed:'
  );

  console.error(error);

  process.exitCode = 1;
});
