/**
 * crypto-js-primitives.js
 *
 * Demonstrates CryptoJS primitives in four categories:
 *
 * cipher:
 *   - AES-128
 *   - AES-192
 *   - AES-256
 *   - DES
 *   - TripleDES
 *   - Blowfish
 *   - Rabbit
 *   - RabbitLegacy
 *   - RC4
 *   - RC4Drop
 *   - AES block modes
 *   - AES padding schemes
 *
 * digest:
 *   - MD5
 *   - SHA-1
 *   - SHA-224
 *   - SHA-256
 *   - SHA-384
 *   - SHA-512
 *   - CryptoJS SHA3/Keccak variants
 *   - RIPEMD-160
 *
 * mac:
 *   - HMAC-MD5
 *   - HMAC-SHA-1
 *   - HMAC-SHA-224
 *   - HMAC-SHA-256
 *   - HMAC-SHA-384
 *   - HMAC-SHA-512
 *   - HMAC-SHA3/Keccak
 *   - HMAC-RIPEMD-160
 *
 * kdf:
 *   - PBKDF2
 *   - EvpKDF
 *
 * Install:
 *
 *   npm install crypto-js@4.2.0
 *
 * Run:
 *
 *   node crypto-js-primitives.js
 */

'use strict';

const assert = require('node:assert/strict');
const CryptoJS = require('crypto-js');

const MESSAGE = 'The British are coming!';
const PASSPHRASE = 'correct horse battery staple';
const MAC_KEY = 'example authentication key';

/**
 * Print a section heading.
 */
function section(title) {
  console.log(`\n${'='.repeat(72)}`);
  console.log(title);
  console.log('='.repeat(72));
}

/**
 * Compare two CryptoJS WordArray values.
 */
function assertWordArraysEqual(
  actual,
  expected,
  label
) {
  assert.equal(
    actual.toString(CryptoJS.enc.Hex),
    expected.toString(CryptoJS.enc.Hex),
    `${label} values did not match`
  );
}

/**
 * Shorten long output values.
 */
function preview(value, length = 90) {
  const text = String(value);

  return text.length > length
    ? `${text.slice(0, length)}...`
    : text;
}

/* ========================================================================== */
/* 1. CIPHERS                                                                 */
/* ========================================================================== */

/**
 * Test a cipher using CryptoJS passphrase-based
 * encryption and decryption.
 */
function testPassphraseCipher(
  name,
  cipher,
  options = undefined
) {
  const encrypted = cipher.encrypt(
    MESSAGE,
    PASSPHRASE,
    options
  );

  const serializedCiphertext =
    encrypted.toString();

  const decrypted = cipher.decrypt(
    serializedCiphertext,
    PASSPHRASE,
    options
  );

  const plaintext = decrypted.toString(
    CryptoJS.enc.Utf8
  );

  assert.equal(
    plaintext,
    MESSAGE,
    `${name} decryption failed`
  );

  console.log(`\n${name}`);
  console.log(
    'Ciphertext:',
    preview(serializedCiphertext)
  );
  console.log(
    'Decrypted: ',
    plaintext
  );
}

/**
 * Test every main cipher algorithm.
 */
function testCipherAlgorithms() {
  section('1. Cipher algorithms');

  testPassphraseCipher(
    'AES',
    CryptoJS.AES
  );

  testPassphraseCipher(
    'DES',
    CryptoJS.DES
  );

  testPassphraseCipher(
    'TripleDES',
    CryptoJS.TripleDES
  );

  testPassphraseCipher(
    'Blowfish',
    CryptoJS.Blowfish
  );

  testPassphraseCipher(
    'Rabbit',
    CryptoJS.Rabbit
  );

  testPassphraseCipher(
    'RabbitLegacy',
    CryptoJS.RabbitLegacy
  );

  testPassphraseCipher(
    'RC4',
    CryptoJS.RC4
  );

  /*
   * RC4Drop discards the initial portion of the
   * RC4 keystream.
   *
   * The drop value is expressed in 32-bit words.
   */
  testPassphraseCipher(
    'RC4Drop',
    CryptoJS.RC4Drop,
    {
      drop: 3072 / 4,
    }
  );
}

/**
 * Test AES-128, AES-192, and AES-256.
 *
 * CryptoJS chooses the AES variant according to
 * the supplied key size.
 */
function testAesKeySizes() {
  section(
    '1.1 AES-128, AES-192, and AES-256'
  );

  const iv = CryptoJS.enc.Hex.parse(
    '000102030405060708090a0b0c0d0e0f'
  );

  const keys = [
    {
      name: 'AES-128',
      key: CryptoJS.enc.Hex.parse(
        '000102030405060708090a0b0c0d0e0f'
      ),
    },
    {
      name: 'AES-192',
      key: CryptoJS.enc.Hex.parse(
        '000102030405060708090a0b0c0d0e0f' +
        '1011121314151617'
      ),
    },
    {
      name: 'AES-256',
      key: CryptoJS.enc.Hex.parse(
        '000102030405060708090a0b0c0d0e0f' +
        '101112131415161718191a1b1c1d1e1f'
      ),
    },
  ];

  for (const { name, key } of keys) {
    const options = {
      iv,
      mode: CryptoJS.mode.CBC,
      padding: CryptoJS.pad.Pkcs7,
    };

    const encrypted = CryptoJS.AES.encrypt(
      MESSAGE,
      key,
      options
    );

    const decrypted = CryptoJS.AES.decrypt(
      encrypted,
      key,
      options
    );

    const plaintext = decrypted.toString(
      CryptoJS.enc.Utf8
    );

    assert.equal(
      plaintext,
      MESSAGE,
      `${name} decryption failed`
    );

    console.log(`\n${name}`);
    console.log(
      'Ciphertext:',
      encrypted.ciphertext.toString(
        CryptoJS.enc.Hex
      )
    );
    console.log(
      'Decrypted: ',
      plaintext
    );
  }
}

/**
 * Test the block modes provided by CryptoJS.
 */
function testAesModes() {
  section('1.2 AES block modes');

  const key = CryptoJS.enc.Hex.parse(
    '000102030405060708090a0b0c0d0e0f' +
    '101112131415161718191a1b1c1d1e1f'
  );

  const iv = CryptoJS.enc.Hex.parse(
    '101112131415161718191a1b1c1d1e1f'
  );

  const modes = [
    ['CBC', CryptoJS.mode.CBC],
    ['CFB', CryptoJS.mode.CFB],
    ['CTR', CryptoJS.mode.CTR],
    ['CTRGladman', CryptoJS.mode.CTRGladman],
    ['OFB', CryptoJS.mode.OFB],
    ['ECB', CryptoJS.mode.ECB],
  ];

  for (const [name, mode] of modes) {
    const options = {
      mode,
      padding: CryptoJS.pad.Pkcs7,
    };

    /*
     * ECB does not use an IV.
     */
    if (name !== 'ECB') {
      options.iv = iv;
    }

    const encrypted = CryptoJS.AES.encrypt(
      MESSAGE,
      key,
      options
    );

    const decrypted = CryptoJS.AES.decrypt(
      encrypted,
      key,
      options
    );

    const plaintext = decrypted.toString(
      CryptoJS.enc.Utf8
    );

    assert.equal(
      plaintext,
      MESSAGE,
      `AES-${name} decryption failed`
    );

    console.log(
      `AES-${name}:`,
      encrypted.ciphertext.toString(
        CryptoJS.enc.Hex
      )
    );
  }
}

/**
 * Test the padding schemes provided by CryptoJS.
 */
function testAesPaddingSchemes() {
  section('1.3 AES padding schemes');

  const key = CryptoJS.enc.Hex.parse(
    '000102030405060708090a0b0c0d0e0f' +
    '101112131415161718191a1b1c1d1e1f'
  );

  const iv = CryptoJS.enc.Hex.parse(
    '101112131415161718191a1b1c1d1e1f'
  );

  const paddings = [
    {
      name: 'Pkcs7',
      padding: CryptoJS.pad.Pkcs7,
      plaintext: 'Padding test',
    },
    {
      name: 'AnsiX923',
      padding: CryptoJS.pad.AnsiX923,
      plaintext: 'Padding test',
    },
    {
      name: 'Iso10126',
      padding: CryptoJS.pad.Iso10126,
      plaintext: 'Padding test',
    },
    {
      name: 'Iso97971',
      padding: CryptoJS.pad.Iso97971,
      plaintext: 'Padding test',
    },
    {
      name: 'ZeroPadding',
      padding: CryptoJS.pad.ZeroPadding,
      plaintext: 'Padding test',
    },
    {
      name: 'NoPadding',

      /*
       * NoPadding requires data aligned to the
       * AES block size of 16 bytes.
       */
      padding: CryptoJS.pad.NoPadding,
      plaintext: '1234567890ABCDEF',
    },
  ];

  for (
    const {
      name,
      padding,
      plaintext,
    } of paddings
  ) {
    const options = {
      iv,
      mode: CryptoJS.mode.CBC,
      padding,
    };

    const encrypted = CryptoJS.AES.encrypt(
      plaintext,
      key,
      options
    );

    const decrypted = CryptoJS.AES.decrypt(
      encrypted,
      key,
      options
    );

    const recovered = decrypted.toString(
      CryptoJS.enc.Utf8
    );

    assert.equal(
      recovered,
      plaintext,
      `${name} padding failed`
    );

    console.log(
      `${name}:`,
      encrypted.ciphertext.toString(
        CryptoJS.enc.Hex
      )
    );
  }
}

/* ========================================================================== */
/* 2. DIGESTS                                                                 */
/* ========================================================================== */

/**
 * Test a one-shot digest operation.
 */
function testDigest(
  name,
  digestFunction,
  options = undefined
) {
  const first = digestFunction(
    MESSAGE,
    options
  );

  const second = digestFunction(
    MESSAGE,
    options
  );

  assertWordArraysEqual(
    first,
    second,
    name
  );

  console.log(
    `${name}:`,
    first.toString(CryptoJS.enc.Hex)
  );
}

/**
 * Test every digest algorithm.
 */
function testDigests() {
  section('2. Digest algorithms');

  testDigest(
    'MD5',
    CryptoJS.MD5
  );

  testDigest(
    'SHA-1',
    CryptoJS.SHA1
  );

  testDigest(
    'SHA-224',
    CryptoJS.SHA224
  );

  testDigest(
    'SHA-256',
    CryptoJS.SHA256
  );

  testDigest(
    'SHA-384',
    CryptoJS.SHA384
  );

  testDigest(
    'SHA-512',
    CryptoJS.SHA512
  );

  /*
   * CryptoJS exposes these through its SHA3 API.
   * The implementation is commonly identified as
   * the Keccak variant.
   */
  testDigest(
    'SHA3/Keccak-224',
    CryptoJS.SHA3,
    {
      outputLength: 224,
    }
  );

  testDigest(
    'SHA3/Keccak-256',
    CryptoJS.SHA3,
    {
      outputLength: 256,
    }
  );

  testDigest(
    'SHA3/Keccak-384',
    CryptoJS.SHA3,
    {
      outputLength: 384,
    }
  );

  testDigest(
    'SHA3/Keccak-512',
    CryptoJS.SHA3,
    {
      outputLength: 512,
    }
  );

  testDigest(
    'RIPEMD-160',
    CryptoJS.RIPEMD160
  );
}

/**
 * Test incremental hashing.
 */
function testProgressiveDigest() {
  section(
    '2.1 Progressive SHA-256 hashing'
  );

  const progressiveHasher =
    CryptoJS.algo.SHA256.create();

  progressiveHasher.update(
    'The British '
  );

  progressiveHasher.update(
    'are coming!'
  );

  const progressiveDigest =
    progressiveHasher.finalize();

  const oneShotDigest =
    CryptoJS.SHA256(MESSAGE);

  assertWordArraysEqual(
    progressiveDigest,
    oneShotDigest,
    'Progressive SHA-256'
  );

  console.log(
    'Progressive SHA-256:',
    progressiveDigest.toString(
      CryptoJS.enc.Hex
    )
  );
}

/* ========================================================================== */
/* 3. MESSAGE AUTHENTICATION CODES                                            */
/* ========================================================================== */

/**
 * Test a one-shot HMAC operation.
 */
function testMac(
  name,
  macFunction
) {
  const first = macFunction(
    MESSAGE,
    MAC_KEY
  );

  const second = macFunction(
    MESSAGE,
    MAC_KEY
  );

  assertWordArraysEqual(
    first,
    second,
    name
  );

  console.log(
    `${name}:`,
    first.toString(CryptoJS.enc.Hex)
  );
}

/**
 * Test every HMAC helper.
 */
function testMacs() {
  section(
    '3. Message authentication codes'
  );

  testMac(
    'HMAC-MD5',
    CryptoJS.HmacMD5
  );

  testMac(
    'HMAC-SHA-1',
    CryptoJS.HmacSHA1
  );

  testMac(
    'HMAC-SHA-224',
    CryptoJS.HmacSHA224
  );

  testMac(
    'HMAC-SHA-256',
    CryptoJS.HmacSHA256
  );

  testMac(
    'HMAC-SHA-384',
    CryptoJS.HmacSHA384
  );

  testMac(
    'HMAC-SHA-512',
    CryptoJS.HmacSHA512
  );

  testMac(
    'HMAC-SHA3/Keccak',
    CryptoJS.HmacSHA3
  );

  testMac(
    'HMAC-RIPEMD-160',
    CryptoJS.HmacRIPEMD160
  );
}

/**
 * Test incremental HMAC calculation.
 */
function testProgressiveMac() {
  section(
    '3.1 Progressive HMAC-SHA-256'
  );

  const progressiveHmac =
    CryptoJS.algo.HMAC.create(
      CryptoJS.algo.SHA256,
      MAC_KEY
    );

  progressiveHmac.update(
    'The British '
  );

  progressiveHmac.update(
    'are coming!'
  );

  const progressiveMac =
    progressiveHmac.finalize();

  const oneShotMac =
    CryptoJS.HmacSHA256(
      MESSAGE,
      MAC_KEY
    );

  assertWordArraysEqual(
    progressiveMac,
    oneShotMac,
    'Progressive HMAC-SHA-256'
  );

  console.log(
    'Progressive HMAC-SHA-256:',
    progressiveMac.toString(
      CryptoJS.enc.Hex
    )
  );
}

/* ========================================================================== */
/* 4. KEY-DERIVATION FUNCTIONS                                                */
/* ========================================================================== */

/**
 * Test PBKDF2 with different HMAC digest algorithms.
 *
 * The iteration count is kept moderate so the
 * demonstration finishes quickly.
 */
function testPbkdf2() {
  section('4.1 PBKDF2');

  const password =
    'correct horse battery staple';

  const salt =
    CryptoJS.lib.WordArray.random(16);

  const variants = [
    {
      name: 'PBKDF2-HMAC-SHA-1',
      hasher: CryptoJS.algo.SHA1,
    },
    {
      name: 'PBKDF2-HMAC-SHA-256',
      hasher: CryptoJS.algo.SHA256,
    },
    {
      name: 'PBKDF2-HMAC-SHA-512',
      hasher: CryptoJS.algo.SHA512,
    },
  ];

  for (
    const {
      name,
      hasher,
    } of variants
  ) {
    const options = {
      /*
       * CryptoJS key sizes are measured in
       * 32-bit words.
       *
       * 256 bits / 32 = 8 words.
       */
      keySize: 256 / 32,
      iterations: 10_000,
      hasher,
    };

    const first = CryptoJS.PBKDF2(
      password,
      salt,
      options
    );

    const second = CryptoJS.PBKDF2(
      password,
      salt,
      options
    );

    assertWordArraysEqual(
      first,
      second,
      name
    );

    console.log(`\n${name}`);
    console.log(
      'Salt:',
      salt.toString(CryptoJS.enc.Hex)
    );
    console.log(
      'Key: ',
      first.toString(CryptoJS.enc.Hex)
    );
  }
}

/**
 * Test the OpenSSL-compatible EVP key
 * derivation function exposed by CryptoJS.
 */
function testEvpKdf() {
  section('4.2 EvpKDF');

  const password =
    'correct horse battery staple';

  const salt =
    CryptoJS.lib.WordArray.random(8);

  const variants = [
    {
      name: 'EvpKDF-MD5',
      hasher: CryptoJS.algo.MD5,
    },
    {
      name: 'EvpKDF-SHA-256',
      hasher: CryptoJS.algo.SHA256,
    },
  ];

  for (
    const {
      name,
      hasher,
    } of variants
  ) {
    const options = {
      keySize: 256 / 32,
      iterations: 1_000,
      hasher,
    };

    const first = CryptoJS.EvpKDF(
      password,
      salt,
      options
    );

    const second = CryptoJS.EvpKDF(
      password,
      salt,
      options
    );

    assertWordArraysEqual(
      first,
      second,
      name
    );

    console.log(`\n${name}`);
    console.log(
      'Salt:',
      salt.toString(CryptoJS.enc.Hex)
    );
    console.log(
      'Key: ',
      first.toString(CryptoJS.enc.Hex)
    );
  }
}

/**
 * Run every example.
 */
function main() {
  testCipherAlgorithms();
  testAesKeySizes();
  testAesModes();
  testAesPaddingSchemes();

  testDigests();
  testProgressiveDigest();

  testMacs();
  testProgressiveMac();

  section(
    '4. Key-derivation functions'
  );

  testPbkdf2();
  testEvpKdf();

  section(
    'All crypto-js primitive tests passed'
  );
}

try {
  main();
} catch (error) {
  console.error(
    '\ncrypto-js example failed:'
  );

  console.error(error);

  process.exitCode = 1;
}
