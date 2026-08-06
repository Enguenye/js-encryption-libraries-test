/**
 * password-hashing-examples.js
 *
 * Password hashing examples using:
 *
 * 1. bcrypt
 * 2. Argon2id
 * 3. Argon2i
 * 4. Argon2d
 * 5. PBKDF2-SHA-256
 * 6. PBKDF2-SHA-512
 * 7. scrypt
 *
 * Install:
 *
 *   npm install bcrypt argon2
 *
 * Run:
 *
 *   node password-hashing-examples.js
 */

'use strict';

const assert = require('node:assert/strict');
const { promisify } = require('node:util');

const bcrypt = require('bcrypt');
const argon2 = require('argon2');

const {
  pbkdf2,
  randomBytes,
  scrypt,
  timingSafeEqual,
} = require('node:crypto');

const pbkdf2Async = promisify(pbkdf2);
const scryptAsync = promisify(scrypt);

const PASSWORD = 'correct horse battery staple';
const WRONG_PASSWORD = 'incorrect password';

/**
 * Print a section title.
 */
function section(title) {
  console.log(`\n${'='.repeat(70)}`);
  console.log(title);
  console.log('='.repeat(70));
}

/**
 * Compare two buffers in constant time.
 */
function safeEqual(first, second) {
  const firstBuffer = Buffer.from(first);
  const secondBuffer = Buffer.from(second);

  if (firstBuffer.length !== secondBuffer.length) {
    return false;
  }

  return timingSafeEqual(
    firstBuffer,
    secondBuffer
  );
}

/**
 * Convert a Buffer to Base64URL.
 */
function encodeBase64Url(value) {
  return Buffer.from(value).toString('base64url');
}

/**
 * Convert Base64URL text to a Buffer.
 */
function decodeBase64Url(value) {
  return Buffer.from(value, 'base64url');
}

/**
 * ============================================================
 * 1. bcrypt
 * ============================================================
 */
async function testBcrypt() {
  section('1. bcrypt');

  const cost = 10;

  /*
   * Generate the salt separately.
   */
  const salt = await bcrypt.genSalt(cost);

  /*
   * Hash the password using the generated salt.
   */
  const passwordHash = await bcrypt.hash(
    PASSWORD,
    salt
  );

  /*
   * Verify the correct and incorrect passwords.
   */
  const correctPassword = await bcrypt.compare(
    PASSWORD,
    passwordHash
  );

  const incorrectPassword = await bcrypt.compare(
    WRONG_PASSWORD,
    passwordHash
  );

  /*
   * Read the cost from the stored bcrypt hash.
   */
  const storedCost = bcrypt.getRounds(
    passwordHash
  );

  assert.equal(correctPassword, true);
  assert.equal(incorrectPassword, false);
  assert.equal(storedCost, cost);

  console.log('Salt:');
  console.log(salt);

  console.log('\nStored hash:');
  console.log(passwordHash);

  console.log(
    '\nCorrect password:',
    correctPassword
  );

  console.log(
    'Incorrect password:',
    incorrectPassword
  );

  console.log(
    'Stored cost:',
    storedCost
  );

  /*
   * bcrypt can also generate its own salt when the
   * numeric cost is passed directly to hash().
   */
  const automaticSaltHash = await bcrypt.hash(
    PASSWORD,
    cost
  );

  const automaticHashValid =
    await bcrypt.compare(
      PASSWORD,
      automaticSaltHash
    );

  assert.equal(automaticHashValid, true);

  console.log('\nAutomatic-salt hash:');
  console.log(automaticSaltHash);
}

/**
 * ============================================================
 * 2. Argon2
 * ============================================================
 */
async function testArgon2() {
  section('2. Argon2');

  const variants = [
    {
      name: 'Argon2id',
      type: argon2.argon2id,
    },
    {
      name: 'Argon2i',
      type: argon2.argon2i,
    },
    {
      name: 'Argon2d',
      type: argon2.argon2d,
    },
  ];

  for (const variant of variants) {
    /*
     * The returned PHC string includes:
     *
     * - Argon2 variant
     * - Version
     * - Memory cost
     * - Time cost
     * - Parallelism
     * - Salt
     * - Password hash
     */
    const passwordHash = await argon2.hash(
      PASSWORD,
      {
        type: variant.type,
      }
    );

    const correctPassword =
      await argon2.verify(
        passwordHash,
        PASSWORD
      );

    const incorrectPassword =
      await argon2.verify(
        passwordHash,
        WRONG_PASSWORD
      );

    assert.equal(correctPassword, true);
    assert.equal(incorrectPassword, false);

    console.log(`\n${variant.name}`);

    console.log('Stored hash:');
    console.log(passwordHash);

    console.log(
      'Correct password:',
      correctPassword
    );

    console.log(
      'Incorrect password:',
      incorrectPassword
    );
  }

  /*
   * Example with explicit Argon2id parameters.
   */
  const customArgon2Hash = await argon2.hash(
    PASSWORD,
    {
      type: argon2.argon2id,
      memoryCost: 19_456,
      timeCost: 2,
      parallelism: 1,
      hashLength: 32,
    }
  );

  assert.equal(
    await argon2.verify(
      customArgon2Hash,
      PASSWORD
    ),
    true
  );

  console.log('\nCustom Argon2id hash:');
  console.log(customArgon2Hash);
}

/**
 * ============================================================
 * 3. PBKDF2
 * ============================================================
 */

/**
 * Create a PBKDF2 password record.
 *
 * Format:
 *
 * pbkdf2$DIGEST$ITERATIONS$KEY_LENGTH$SALT$HASH
 */
async function hashPasswordPbkdf2(
  password,
  {
    digest = 'sha512',
    iterations = 210_000,
    keyLength = 32,
  } = {}
) {
  const salt = randomBytes(16);

  const derivedHash = await pbkdf2Async(
    password,
    salt,
    iterations,
    keyLength,
    digest
  );

  return [
    'pbkdf2',
    digest,
    iterations,
    keyLength,
    encodeBase64Url(salt),
    encodeBase64Url(derivedHash),
  ].join('$');
}

/**
 * Verify a password against a PBKDF2 record.
 */
async function verifyPasswordPbkdf2(
  password,
  storedRecord
) {
  const parts = storedRecord.split('$');

  if (parts.length !== 6) {
    return false;
  }

  const [
    algorithm,
    digest,
    iterationsText,
    keyLengthText,
    saltText,
    storedHashText,
  ] = parts;

  if (algorithm !== 'pbkdf2') {
    return false;
  }

  const iterations = Number(
    iterationsText
  );

  const keyLength = Number(
    keyLengthText
  );

  if (
    !Number.isSafeInteger(iterations) ||
    iterations <= 0 ||
    !Number.isSafeInteger(keyLength) ||
    keyLength <= 0
  ) {
    return false;
  }

  const salt = decodeBase64Url(
    saltText
  );

  const storedHash = decodeBase64Url(
    storedHashText
  );

  const candidateHash =
    await pbkdf2Async(
      password,
      salt,
      iterations,
      keyLength,
      digest
    );

  return safeEqual(
    candidateHash,
    storedHash
  );
}

async function testPbkdf2() {
  section('3. PBKDF2');

  const digests = [
    'sha256',
    'sha512',
  ];

  for (const digest of digests) {
    const passwordRecord =
      await hashPasswordPbkdf2(
        PASSWORD,
        {
          digest,
          iterations: 210_000,
          keyLength: 32,
        }
      );

    const correctPassword =
      await verifyPasswordPbkdf2(
        PASSWORD,
        passwordRecord
      );

    const incorrectPassword =
      await verifyPasswordPbkdf2(
        WRONG_PASSWORD,
        passwordRecord
      );

    assert.equal(correctPassword, true);
    assert.equal(incorrectPassword, false);

    console.log(
      `\nPBKDF2-${digest.toUpperCase()}`
    );

    console.log('Stored record:');
    console.log(passwordRecord);

    console.log(
      'Correct password:',
      correctPassword
    );

    console.log(
      'Incorrect password:',
      incorrectPassword
    );
  }
}

/**
 * ============================================================
 * 4. scrypt
 * ============================================================
 */

/**
 * Create a scrypt password record.
 *
 * Format:
 *
 * scrypt$N$r$p$KEY_LENGTH$SALT$HASH
 */
async function hashPasswordScrypt(
  password,
  {
    N = 2 ** 15,
    r = 8,
    p = 1,
    keyLength = 32,
    maxmem = 64 * 1024 * 1024,
  } = {}
) {
  const salt = randomBytes(16);

  const derivedHash = await scryptAsync(
    password,
    salt,
    keyLength,
    {
      N,
      r,
      p,
      maxmem,
    }
  );

  return [
    'scrypt',
    N,
    r,
    p,
    keyLength,
    encodeBase64Url(salt),
    encodeBase64Url(derivedHash),
  ].join('$');
}

/**
 * Verify a password against a scrypt record.
 */
async function verifyPasswordScrypt(
  password,
  storedRecord
) {
  const parts = storedRecord.split('$');

  if (parts.length !== 7) {
    return false;
  }

  const [
    algorithm,
    nText,
    rText,
    pText,
    keyLengthText,
    saltText,
    storedHashText,
  ] = parts;

  if (algorithm !== 'scrypt') {
    return false;
  }

  const N = Number(nText);
  const r = Number(rText);
  const p = Number(pText);
  const keyLength = Number(
    keyLengthText
  );

  if (
    !Number.isSafeInteger(N) ||
    N <= 1 ||
    !Number.isSafeInteger(r) ||
    r <= 0 ||
    !Number.isSafeInteger(p) ||
    p <= 0 ||
    !Number.isSafeInteger(keyLength) ||
    keyLength <= 0
  ) {
    return false;
  }

  const salt = decodeBase64Url(
    saltText
  );

  const storedHash = decodeBase64Url(
    storedHashText
  );

  /*
   * maxmem must be large enough for the stored
   * scrypt parameters.
   */
  const estimatedMemory =
    128 * N * r;

  const maxmem = Math.max(
    64 * 1024 * 1024,
    estimatedMemory * 2
  );

  const candidateHash =
    await scryptAsync(
      password,
      salt,
      keyLength,
      {
        N,
        r,
        p,
        maxmem,
      }
    );

  return safeEqual(
    candidateHash,
    storedHash
  );
}

async function testScrypt() {
  section('4. scrypt');

  const passwordRecord =
    await hashPasswordScrypt(
      PASSWORD,
      {
        N: 2 ** 15,
        r: 8,
        p: 1,
        keyLength: 32,
      }
    );

  const correctPassword =
    await verifyPasswordScrypt(
      PASSWORD,
      passwordRecord
    );

  const incorrectPassword =
    await verifyPasswordScrypt(
      WRONG_PASSWORD,
      passwordRecord
    );

  assert.equal(correctPassword, true);
  assert.equal(incorrectPassword, false);

  console.log('Stored record:');
  console.log(passwordRecord);

  console.log(
    '\nCorrect password:',
    correctPassword
  );

  console.log(
    'Incorrect password:',
    incorrectPassword
  );
}

/**
 * Run every password-hashing example.
 */
async function main() {
  console.log(
    'Node.js version:',
    process.version
  );

  await testBcrypt();
  await testArgon2();
  await testPbkdf2();
  await testScrypt();

  section(
    'All password-hashing tests passed'
  );
}

main().catch((error) => {
  console.error(
    '\nPassword-hashing example failed:'
  );

  console.error(error);

  process.exitCode = 1;
});
