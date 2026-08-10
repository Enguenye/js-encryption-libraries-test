/**
 * node-forge-primitives.js
 *
 * Demonstrates primitives from:
 *
 * node-forge/
 *   pki.rules.ts
 *   cipher.rules.ts
 *   digest.rules.ts
 *   mac.rules.ts
 *
 * PKI:
 *   - RSA key generation
 *   - RSA PEM import/export
 *   - RSA PKCS#1 v1.5 encryption/decryption
 *   - RSA-OAEP SHA-256 encryption/decryption
 *   - RSA PKCS#1 v1.5 signatures
 *   - RSA-PSS signatures
 *   - RSA-KEM
 *   - Ed25519 signatures
 *   - X.509 certificate generation/parsing
 *   - CSR generation/parsing
 *   - PKCS#8 encrypted private keys
 *   - PKCS#12 containers
 *
 * Ciphers:
 *   - AES-128
 *   - AES-192
 *   - AES-256
 *   - AES-ECB
 *   - AES-CBC
 *   - AES-CFB
 *   - AES-OFB
 *   - AES-CTR
 *   - AES-GCM
 *   - DES-ECB
 *   - DES-CBC
 *   - 3DES-ECB
 *   - 3DES-CBC
 *   - RC2
 *
 * Digests:
 *   - MD5
 *   - SHA-1
 *   - SHA-256
 *   - SHA-384
 *   - SHA-512
 *   - SHA-512/224
 *   - SHA-512/256
 *   - Progressive hashing
 *
 * MAC:
 *   - HMAC-MD5
 *   - HMAC-SHA-1
 *   - HMAC-SHA-256
 *   - HMAC-SHA-384
 *   - HMAC-SHA-512
 *   - HMAC-SHA-512/224
 *   - HMAC-SHA-512/256
 *   - Progressive HMAC
 *
 * Install:
 *
 *   npm install node-forge@1.4.0
 *
 * Run:
 *
 *   node node-forge-primitives.js
 */

'use strict';

const assert = require('node:assert/strict');
const forge = require('node-forge');

const MESSAGE = 'The British are coming!';
const MODIFIED_MESSAGE = 'The British are not coming!';

const PASSWORD = 'correct horse battery staple';
const MAC_KEY = 'example authentication key';


/* ========================================================================== */
/* HELPERS                                                                    */
/* ========================================================================== */

function section(title) {
  console.log(`\n${'='.repeat(72)}`);
  console.log(title);
  console.log('='.repeat(72));
}


function preview(bytes, length = 16) {
  const hex = forge.util.bytesToHex(bytes);

  return hex.length > length * 2
    ? `${hex.slice(0, length * 2)}...`
    : hex;
}


function assertBytesEqual(
  first,
  second,
  label
) {
  assert.equal(
    forge.util.bytesToHex(first),
    forge.util.bytesToHex(second),
    `${label} values did not match`
  );
}


/* ========================================================================== */
/* 1. PKI                                                                     */
/* ========================================================================== */

/**
 * Generate an RSA key pair.
 */
function generateRsaKeys() {
  section('1. RSA key generation');

  /*
   * Forge can generate RSA keys synchronously.
   *
   * 2048-bit RSA is used for this example.
   */
  const keys =
    forge.pki.rsa.generateKeyPair({
      bits: 2048,
      e: 0x10001,
    });

  console.log(
    'RSA modulus bits:',
    keys.publicKey.n.bitLength()
  );

  console.log(
    'Public exponent:',
    keys.publicKey.e.toString(10)
  );

  return keys;
}


/**
 * Export and import RSA public/private keys.
 */
function testRsaPem(keys) {
  section(
    '1.1 RSA PEM import/export'
  );

  const publicPem =
    forge.pki.publicKeyToPem(
      keys.publicKey
    );

  const privatePem =
    forge.pki.privateKeyToPem(
      keys.privateKey
    );

  console.log(
    'Public PEM:',
    publicPem.split('\n')[0]
  );

  console.log(
    'Private PEM:',
    privatePem.split('\n')[0]
  );

  const importedPublicKey =
    forge.pki.publicKeyFromPem(
      publicPem
    );

  const importedPrivateKey =
    forge.pki.privateKeyFromPem(
      privatePem
    );

  assert.equal(
    importedPublicKey.n.toString(16),
    keys.publicKey.n.toString(16)
  );

  assert.equal(
    importedPrivateKey.n.toString(16),
    keys.privateKey.n.toString(16)
  );

  console.log(
    'Public key import successful:',
    true
  );

  console.log(
    'Private key import successful:',
    true
  );
}


/**
 * RSA PKCS#1 v1.5 encryption.
 *
 * Included because node-forge exposes it,
 * although OAEP is normally preferable.
 */
function testRsaPkcs1Encryption(keys) {
  section(
    '1.2 RSA PKCS#1 v1.5 encryption'
  );

  const encrypted =
    keys.publicKey.encrypt(
      MESSAGE,
      'RSAES-PKCS1-V1_5'
    );

  const decrypted =
    keys.privateKey.decrypt(
      encrypted,
      'RSAES-PKCS1-V1_5'
    );

  assert.equal(
    decrypted,
    MESSAGE
  );

  console.log(
    'Ciphertext:',
    preview(encrypted)
  );

  console.log(
    'Decrypted:',
    decrypted
  );
}


/**
 * RSA-OAEP with SHA-256.
 */
function testRsaOaep(keys) {
  section(
    '1.3 RSA-OAEP SHA-256'
  );

  const encrypted =
    keys.publicKey.encrypt(
      MESSAGE,
      'RSA-OAEP',
      {
        md:
          forge.md.sha256.create(),

        mgf1: {
          md:
            forge.md.sha256.create(),
        },
      }
    );

  const decrypted =
    keys.privateKey.decrypt(
      encrypted,
      'RSA-OAEP',
      {
        md:
          forge.md.sha256.create(),

        mgf1: {
          md:
            forge.md.sha256.create(),
        },
      }
    );

  assert.equal(
    decrypted,
    MESSAGE
  );

  console.log(
    'Ciphertext:',
    preview(encrypted)
  );

  console.log(
    'Decrypted:',
    decrypted
  );
}


/**
 * RSA PKCS#1 v1.5 signature.
 */
function testRsaPkcs1Signature(keys) {
  section(
    '1.4 RSA PKCS#1 v1.5 signature'
  );

  const signingDigest =
    forge.md.sha256.create();

  signingDigest.update(
    MESSAGE,
    'utf8'
  );

  const signature =
    keys.privateKey.sign(
      signingDigest
    );

  const verificationDigest =
    forge.md.sha256.create();

  verificationDigest.update(
    MESSAGE,
    'utf8'
  );

  const valid =
    keys.publicKey.verify(
      verificationDigest
        .digest()
        .getBytes(),

      signature
    );

  const modifiedDigest =
    forge.md.sha256.create();

  modifiedDigest.update(
    MODIFIED_MESSAGE,
    'utf8'
  );

  const modifiedValid =
    keys.publicKey.verify(
      modifiedDigest
        .digest()
        .getBytes(),

      signature
    );

  assert.equal(valid, true);

  assert.equal(
    modifiedValid,
    false
  );

  console.log(
    'Signature:',
    preview(signature)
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
 * RSA-PSS with:
 *
 * - SHA-256
 * - MGF1-SHA-256
 * - 32-byte salt
 */
function testRsaPss(keys) {
  section(
    '1.5 RSA-PSS SHA-256'
  );

  const signingDigest =
    forge.md.sha256.create();

  signingDigest.update(
    MESSAGE,
    'utf8'
  );

  const signingPss =
    forge.pss.create({
      md:
        forge.md.sha256.create(),

      mgf:
        forge.mgf.mgf1.create(
          forge.md.sha256.create()
        ),

      saltLength: 32,
    });

  const signature =
    keys.privateKey.sign(
      signingDigest,
      signingPss
    );

  const verificationDigest =
    forge.md.sha256.create();

  verificationDigest.update(
    MESSAGE,
    'utf8'
  );

  const verificationPss =
    forge.pss.create({
      md:
        forge.md.sha256.create(),

      mgf:
        forge.mgf.mgf1.create(
          forge.md.sha256.create()
        ),

      saltLength: 32,
    });

  const valid =
    keys.publicKey.verify(
      verificationDigest
        .digest()
        .getBytes(),

      signature,

      verificationPss
    );

  assert.equal(
    valid,
    true
  );

  console.log(
    'RSA-PSS signature:',
    preview(signature)
  );

  console.log(
    'Signature valid:',
    valid
  );
}


/**
 * RSA-KEM.
 *
 * Generates a random shared secret and
 * encapsulates it using RSA.
 */
function testRsaKem(keys) {
  section('1.6 RSA-KEM');

  const senderKdf =
    new forge.kem.kdf1(
      forge.md.sha256.create()
    );

  const senderKem =
    forge.kem.rsa.create(
      senderKdf
    );

  const result =
    senderKem.encrypt(
      keys.publicKey,
      32
    );

  console.log(
    'Encapsulation:',
    preview(
      result.encapsulation
    )
  );

  console.log(
    'Sender shared key:',
    preview(result.key)
  );

  const receiverKdf =
    new forge.kem.kdf1(
      forge.md.sha256.create()
    );

  const receiverKem =
    forge.kem.rsa.create(
      receiverKdf
    );

  const receiverKey =
    receiverKem.decrypt(
      keys.privateKey,
      result.encapsulation,
      32
    );

  assertBytesEqual(
    result.key,
    receiverKey,
    'RSA-KEM shared key'
  );

  console.log(
    'Receiver shared key:',
    preview(receiverKey)
  );

  console.log(
    'Shared keys match:',
    true
  );
}


/**
 * Ed25519 digital signatures.
 */
function testEd25519() {
  section(
    '1.7 Ed25519 signatures'
  );

  const ed25519 =
    forge.pki.ed25519;

  const keys =
    ed25519.generateKeyPair();

  const signature =
    ed25519.sign({
      message: MESSAGE,
      encoding: 'utf8',
      privateKey:
        keys.privateKey,
    });

  const valid =
    ed25519.verify({
      message: MESSAGE,
      encoding: 'utf8',
      signature,
      publicKey:
        keys.publicKey,
    });

  const modifiedValid =
    ed25519.verify({
      message:
        MODIFIED_MESSAGE,

      encoding: 'utf8',

      signature,

      publicKey:
        keys.publicKey,
    });

  assert.equal(
    valid,
    true
  );

  assert.equal(
    modifiedValid,
    false
  );

  console.log(
    'Public key:',
    Buffer
      .from(keys.publicKey)
      .toString('hex')
      .slice(0, 32) + '...'
  );

  console.log(
    'Signature:',
    Buffer
      .from(signature)
      .toString('hex')
      .slice(0, 32) + '...'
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


/* ========================================================================== */
/* X.509                                                                      */
/* ========================================================================== */

function createCertificate(keys) {
  section(
    '1.8 X.509 certificate'
  );

  const cert =
    forge.pki.createCertificate();

  cert.publicKey =
    keys.publicKey;

  cert.serialNumber = '01';

  cert.validity.notBefore =
    new Date();

  cert.validity.notAfter =
    new Date();

  cert.validity.notAfter.setFullYear(
    cert.validity.notBefore
      .getFullYear() + 1
  );

  const attributes = [
    {
      name: 'commonName',
      value: 'example.org',
    },
    {
      name: 'organizationName',
      value:
        'Node Forge Example',
    },
    {
      name: 'countryName',
      value: 'US',
    },
  ];

  /*
   * Self-signed certificate.
   */
  cert.setSubject(attributes);
  cert.setIssuer(attributes);

  cert.setExtensions([
    {
      name:
        'basicConstraints',

      cA: true,
    },
    {
      name: 'keyUsage',

      digitalSignature: true,
      keyCertSign: true,
      keyEncipherment: true,
    },
    {
      name: 'subjectAltName',

      altNames: [
        {
          type: 2,
          value:
            'example.org',
        },
        {
          type: 2,
          value:
            'www.example.org',
        },
      ],
    },
  ]);

  /*
   * Sign certificate using RSA/SHA-256.
   */
  cert.sign(
    keys.privateKey,
    forge.md.sha256.create()
  );

  const verified =
    cert.verify(cert);

  assert.equal(
    verified,
    true
  );

  console.log(
    'Certificate signature valid:',
    verified
  );

  /*
   * Convert certificate to PEM.
   */
  const certPem =
    forge.pki.certificateToPem(
      cert
    );

  console.log(
    'PEM:',
    certPem.split('\n')[0]
  );

  /*
   * Parse PEM back into certificate.
   */
  const parsedCertificate =
    forge.pki.certificateFromPem(
      certPem
    );

  console.log(
    'Common Name:',
    parsedCertificate
      .subject
      .getField('CN')
      .value
  );

  /*
   * Public-key fingerprint.
   */
  const fingerprint =
    forge.pki
      .getPublicKeyFingerprint(
        parsedCertificate.publicKey,
        {
          md:
            forge.md.sha256.create(),

          encoding: 'hex',

          delimiter: ':',
        }
      );

  console.log(
    'SHA-256 public-key fingerprint:',
    fingerprint
  );

  return cert;
}


/* ========================================================================== */
/* PKCS#10 CSR                                                                */
/* ========================================================================== */

function testCsr(keys) {
  section(
    '1.9 PKCS#10 CSR'
  );

  const csr =
    forge.pki
      .createCertificationRequest();

  csr.publicKey =
    keys.publicKey;

  csr.setSubject([
    {
      name: 'commonName',
      value: 'example.org',
    },
    {
      name: 'organizationName',
      value:
        'Node Forge Example',
    },
  ]);

  csr.setAttributes([
    {
      name:
        'extensionRequest',

      extensions: [
        {
          name:
            'subjectAltName',

          altNames: [
            {
              type: 2,
              value:
                'example.org',
            },
            {
              type: 2,
              value:
                'www.example.org',
            },
          ],
        },
      ],
    },
  ]);

  csr.sign(
    keys.privateKey,
    forge.md.sha256.create()
  );

  assert.equal(
    csr.verify(),
    true
  );

  const pem =
    forge.pki
      .certificationRequestToPem(
        csr
      );

  console.log(
    'CSR:',
    pem.split('\n')[0]
  );

  const parsedCsr =
    forge.pki
      .certificationRequestFromPem(
        pem
      );

  assert.equal(
    parsedCsr.verify(),
    true
  );

  console.log(
    'CSR signature valid:',
    parsedCsr.verify()
  );

  console.log(
    'CSR Common Name:',
    parsedCsr
      .subject
      .getField('CN')
      .value
  );
}


/* ========================================================================== */
/* PKCS#8                                                                     */
/* ========================================================================== */

function testPkcs8(keys) {
  section(
    '1.10 PKCS#8 encrypted private key'
  );

  /*
   * Convert RSA private key to ASN.1.
   */
  const rsaPrivateKey =
    forge.pki.privateKeyToAsn1(
      keys.privateKey
    );

  /*
   * Wrap it in PKCS#8 PrivateKeyInfo.
   */
  const privateKeyInfo =
    forge.pki.wrapRsaPrivateKey(
      rsaPrivateKey
    );

  /*
   * Password encrypt the PKCS#8 structure.
   */
  const encryptedInfo =
    forge.pki.encryptPrivateKeyInfo(
      privateKeyInfo,
      PASSWORD,
      {
        algorithm: 'aes256',
      }
    );

  const encryptedPem =
    forge.pki
      .encryptedPrivateKeyToPem(
        encryptedInfo
      );

  console.log(
    'Encrypted PKCS#8:',
    encryptedPem.split('\n')[0]
  );

  /*
   * Parse and decrypt it.
   */
  const parsedEncryptedInfo =
    forge.pki
      .encryptedPrivateKeyFromPem(
        encryptedPem
      );

  const decryptedInfo =
    forge.pki.decryptPrivateKeyInfo(
      parsedEncryptedInfo,
      PASSWORD
    );

  const recoveredKey =
    forge.pki.privateKeyFromAsn1(
      decryptedInfo
    );

  assert.equal(
    recoveredKey.n.toString(16),
    keys.privateKey.n.toString(16)
  );

  console.log(
    'Private key recovered:',
    true
  );
}


/* ========================================================================== */
/* PKCS#12                                                                    */
/* ========================================================================== */

function testPkcs12(
  keys,
  certificate
) {
  section(
    '1.11 PKCS#12 / PFX'
  );

  const p12Asn1 =
    forge.pkcs12.toPkcs12Asn1(
      keys.privateKey,
      [certificate],
      PASSWORD
    );

  const p12Der =
    forge.asn1
      .toDer(p12Asn1)
      .getBytes();

  console.log(
    'PKCS#12 size:',
    p12Der.length,
    'bytes'
  );

  /*
   * Parse it again.
   */
  const parsedAsn1 =
    forge.asn1.fromDer(
      p12Der
    );

  const p12 =
    forge.pkcs12
      .pkcs12FromAsn1(
        parsedAsn1,
        PASSWORD
      );

  const certificateBags =
    p12.getBags({
      bagType:
        forge.pki.oids.certBag,
    });

  const certificates =
    certificateBags[
      forge.pki.oids.certBag
    ];

  assert.ok(
    certificates.length > 0
  );

  console.log(
    'Certificates recovered:',
    certificates.length
  );
}


/* ========================================================================== */
/* 2. CIPHERS                                                                 */
/* ========================================================================== */

/**
 * Generic block-cipher round-trip.
 */
function testCipher(
  name,
  key,
  iv
) {
  const cipher =
    forge.cipher.createCipher(
      name,
      key
    );

  if (iv === null) {
    cipher.start({});
  } else {
    cipher.start({
      iv,
    });
  }

  cipher.update(
    forge.util.createBuffer(
      MESSAGE,
      'utf8'
    )
  );

  const encryptedSuccessfully =
    cipher.finish();

  assert.equal(
    encryptedSuccessfully,
    true
  );

  const encryptedBytes =
    cipher.output.getBytes();

  const decipher =
    forge.cipher.createDecipher(
      name,
      key
    );

  if (iv === null) {
    decipher.start({});
  } else {
    decipher.start({
      iv,
    });
  }

  decipher.update(
    forge.util.createBuffer(
      encryptedBytes
    )
  );

  const decryptedSuccessfully =
    decipher.finish();

  assert.equal(
    decryptedSuccessfully,
    true
  );

  const decrypted =
    forge.util.decodeUtf8(
      decipher.output.getBytes()
    );

  assert.equal(
    decrypted,
    MESSAGE
  );

  console.log(`\n${name}`);

  console.log(
    'Ciphertext:',
    preview(encryptedBytes)
  );

  console.log(
    'Decrypted:',
    decrypted
  );
}


/**
 * AES key sizes.
 */
function testAesKeySizes() {
  section(
    '2. AES key sizes'
  );

  const iv =
    forge.random.getBytesSync(
      16
    );

  const keySizes = [
    {
      name: 'AES-128-CBC',
      bytes: 16,
    },
    {
      name: 'AES-192-CBC',
      bytes: 24,
    },
    {
      name: 'AES-256-CBC',
      bytes: 32,
    },
  ];

  for (
    const {
      name,
      bytes,
    } of keySizes
  ) {
    const key =
      forge.random.getBytesSync(
        bytes
      );

    /*
     * AES algorithm size is selected
     * from the supplied key length.
     */
    testCipher(
      'AES-CBC',
      key,
      iv
    );

    console.log(
      `${name} key size:`,
      bytes * 8,
      'bits'
    );
  }
}


/**
 * AES modes.
 */
function testAesModes() {
  section(
    '2.1 AES block modes'
  );

  const key =
    forge.random.getBytesSync(
      32
    );

  const iv =
    forge.random.getBytesSync(
      16
    );

  testCipher(
    'AES-ECB',
    key,
    null
  );

  testCipher(
    'AES-CBC',
    key,
    iv
  );

  testCipher(
    'AES-CFB',
    key,
    iv
  );

  testCipher(
    'AES-OFB',
    key,
    iv
  );

  testCipher(
    'AES-CTR',
    key,
    iv
  );
}


/**
 * AES-GCM authenticated encryption.
 */
function testAesGcm() {
  section(
    '2.2 AES-GCM'
  );

  const key =
    forge.random.getBytesSync(
      32
    );

  /*
   * 12-byte IV is conventional for GCM.
   */
  const iv =
    forge.random.getBytesSync(
      12
    );

  const aad =
    'authenticated metadata';

  const cipher =
    forge.cipher.createCipher(
      'AES-GCM',
      key
    );

  cipher.start({
    iv,

    additionalData: aad,

    tagLength: 128,
  });

  cipher.update(
    forge.util.createBuffer(
      MESSAGE,
      'utf8'
    )
  );

  assert.equal(
    cipher.finish(),
    true
  );

  const ciphertext =
    cipher.output.getBytes();

  const tag =
    cipher.mode.tag.getBytes();

  console.log(
    'Ciphertext:',
    preview(ciphertext)
  );

  console.log(
    'Authentication tag:',
    forge.util.bytesToHex(tag)
  );

  const decipher =
    forge.cipher.createDecipher(
      'AES-GCM',
      key
    );

  decipher.start({
    iv,

    additionalData: aad,

    tagLength: 128,

    tag,
  });

  decipher.update(
    forge.util.createBuffer(
      ciphertext
    )
  );

  const authenticated =
    decipher.finish();

  assert.equal(
    authenticated,
    true
  );

  const decrypted =
    forge.util.decodeUtf8(
      decipher.output.getBytes()
    );

  assert.equal(
    decrypted,
    MESSAGE
  );

  console.log(
    'Authentication valid:',
    authenticated
  );

  console.log(
    'Decrypted:',
    decrypted
  );
}


/**
 * DES and Triple-DES.
 */
function testDes() {
  section(
    '2.3 DES and Triple-DES'
  );

  const desKey =
    forge.random.getBytesSync(
      8
    );

  const tripleDesKey =
    forge.random.getBytesSync(
      24
    );

  const iv =
    forge.random.getBytesSync(
      8
    );

  testCipher(
    'DES-ECB',
    desKey,
    null
  );

  testCipher(
    'DES-CBC',
    desKey,
    iv
  );

  testCipher(
    '3DES-ECB',
    tripleDesKey,
    null
  );

  testCipher(
    '3DES-CBC',
    tripleDesKey,
    iv
  );
}


/**
 * RC2 encryption/decryption.
 */
function testRc2() {
  section('2.4 RC2');

  const key =
    forge.random.getBytesSync(
      16
    );

  const iv =
    forge.random.getBytesSync(
      8
    );

  const cipher =
    forge.rc2
      .createEncryptionCipher(
        key
      );

  cipher.start(iv);

  cipher.update(
    forge.util.createBuffer(
      MESSAGE,
      'utf8'
    )
  );

  assert.equal(
    cipher.finish(),
    true
  );

  const encrypted =
    cipher.output.getBytes();

  console.log(
    'Ciphertext:',
    preview(encrypted)
  );

  const decipher =
    forge.rc2
      .createDecryptionCipher(
        key
      );

  decipher.start(iv);

  decipher.update(
    forge.util.createBuffer(
      encrypted
    )
  );

  assert.equal(
    decipher.finish(),
    true
  );

  const decrypted =
    forge.util.decodeUtf8(
      decipher.output.getBytes()
    );

  assert.equal(
    decrypted,
    MESSAGE
  );

  console.log(
    'Decrypted:',
    decrypted
  );
}


/* ========================================================================== */
/* 3. DIGESTS                                                                 */
/* ========================================================================== */

function testDigest(
  name,
  createDigest
) {
  const digest =
    createDigest();

  digest.update(
    MESSAGE,
    'utf8'
  );

  const hash =
    digest.digest();

  console.log(
    `${name}:`,
    hash.toHex()
  );

  return hash;
}


function testDigests() {
  section(
    '3. Message digests'
  );

  testDigest(
    'MD5',
    () =>
      forge.md.md5.create()
  );

  testDigest(
    'SHA-1',
    () =>
      forge.md.sha1.create()
  );

  testDigest(
    'SHA-256',
    () =>
      forge.md.sha256.create()
  );

  testDigest(
    'SHA-384',
    () =>
      forge.md.sha384.create()
  );

  testDigest(
    'SHA-512',
    () =>
      forge.md.sha512.create()
  );

  testDigest(
    'SHA-512/224',
    () =>
      forge.md.sha512
        .sha224.create()
  );

  testDigest(
    'SHA-512/256',
    () =>
      forge.md.sha512
        .sha256.create()
  );
}


/**
 * Progressive / streaming hashing.
 */
function testProgressiveDigest() {
  section(
    '3.1 Progressive SHA-256'
  );

  const progressive =
    forge.md.sha256.create();

  progressive.update(
    'The British ',
    'utf8'
  );

  progressive.update(
    'are coming!',
    'utf8'
  );

  const progressiveHash =
    progressive.digest();

  const oneShot =
    forge.md.sha256.create();

  oneShot.update(
    MESSAGE,
    'utf8'
  );

  const oneShotHash =
    oneShot.digest();

  assert.equal(
    progressiveHash.toHex(),
    oneShotHash.toHex()
  );

  console.log(
    'Progressive SHA-256:',
    progressiveHash.toHex()
  );

  console.log(
    'Matches one-shot:',
    true
  );
}


/* ========================================================================== */
/* 4. MAC                                                                     */
/* ========================================================================== */

/**
 * Calculate an HMAC using a Forge
 * message digest implementation.
 */
function testHmac(
  name,
  createDigest
) {
  const hmac =
    forge.hmac.create();

  hmac.start(
    createDigest(),
    MAC_KEY
  );

  hmac.update(
    MESSAGE
  );

  const mac =
    hmac.digest();

  /*
   * Recalculate it to verify that the
   * same key + message produces the same MAC.
   */
  const verificationHmac =
    forge.hmac.create();

  verificationHmac.start(
    createDigest(),
    MAC_KEY
  );

  verificationHmac.update(
    MESSAGE
  );

  const verificationMac =
    verificationHmac.digest();

  assert.equal(
    mac.toHex(),
    verificationMac.toHex()
  );

  console.log(
    `${name}:`,
    mac.toHex()
  );
}


function testMacs() {
  section(
    '4. HMAC'
  );

  testHmac(
    'HMAC-MD5',
    () =>
      forge.md.md5.create()
  );

  testHmac(
    'HMAC-SHA-1',
    () =>
      forge.md.sha1.create()
  );

  testHmac(
    'HMAC-SHA-256',
    () =>
      forge.md.sha256.create()
  );

  testHmac(
    'HMAC-SHA-384',
    () =>
      forge.md.sha384.create()
  );

  testHmac(
    'HMAC-SHA-512',
    () =>
      forge.md.sha512.create()
  );

  testHmac(
    'HMAC-SHA-512/224',
    () =>
      forge.md.sha512
        .sha224.create()
  );

  testHmac(
    'HMAC-SHA-512/256',
    () =>
      forge.md.sha512
        .sha256.create()
  );
}


/**
 * Progressive HMAC example.
 */
function testProgressiveHmac() {
  section(
    '4.1 Progressive HMAC-SHA-256'
  );

  const progressiveHmac =
    forge.hmac.create();

  progressiveHmac.start(
    forge.md.sha256.create(),
    MAC_KEY
  );

  progressiveHmac.update(
    'The British '
  );

  progressiveHmac.update(
    'are coming!'
  );

  const progressiveMac =
    progressiveHmac.digest();

  const oneShotHmac =
    forge.hmac.create();

  oneShotHmac.start(
    forge.md.sha256.create(),
    MAC_KEY
  );

  oneShotHmac.update(
    MESSAGE
  );

  const oneShotMac =
    oneShotHmac.digest();

  assert.equal(
    progressiveMac.toHex(),
    oneShotMac.toHex()
  );

  console.log(
    'Progressive HMAC-SHA-256:',
    progressiveMac.toHex()
  );

  console.log(
    'Matches one-shot:',
    true
  );
}


/* ========================================================================== */
/* MAIN                                                                       */
/* ========================================================================== */

function main() {
  console.log(
    'node-forge version:',
    require(
      'node-forge/package.json'
    ).version
  );

  /*
   * PKI
   */
  const rsaKeys =
    generateRsaKeys();

  testRsaPem(
    rsaKeys
  );

  testRsaPkcs1Encryption(
    rsaKeys
  );

  testRsaOaep(
    rsaKeys
  );

  testRsaPkcs1Signature(
    rsaKeys
  );

  testRsaPss(
    rsaKeys
  );

  testRsaKem(
    rsaKeys
  );

  testEd25519();

  const certificate =
    createCertificate(
      rsaKeys
    );

  testCsr(
    rsaKeys
  );

  testPkcs8(
    rsaKeys
  );

  testPkcs12(
    rsaKeys,
    certificate
  );

  /*
   * Ciphers
   */
  testAesKeySizes();
  testAesModes();
  testAesGcm();

  testDes();
  testRc2();

  /*
   * Digests
   */
  testDigests();

  testProgressiveDigest();

  /*
   * MAC
   */
  testMacs();

  testProgressiveHmac();

  section(
    'All node-forge primitive tests passed'
  );
}


try {
  main();
} catch (error) {
  console.error(
    '\nnode-forge example failed:'
  );

  console.error(error);

  process.exitCode = 1;
}
