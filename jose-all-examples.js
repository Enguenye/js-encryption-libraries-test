
const { createServer } = require('node:http');

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function section(title) {
  console.log(`\n${'='.repeat(72)}`);
  console.log(title);
  console.log('='.repeat(72));
}

function preview(value, length = 100) {
  const text =
    typeof value === 'string'
      ? value
      : JSON.stringify(value, null, 2);

  return text.length > length
    ? `${text.slice(0, length)}...`
    : text;
}

function bytesToText(bytes) {
  return decoder.decode(bytes);
}

async function main() {
  /*
   * `jose` version 6 is an ESM package.
   *
   * Dynamic import lets this normal .js file run without requiring:
   *
   *   "type": "module"
   *
   * in package.json.
   */
  const jose = await import('jose');

  const {
    // JWS
    CompactSign,
    compactVerify,
    FlattenedSign,
    flattenedVerify,
    GeneralSign,
    generalVerify,

    // JWE
    CompactEncrypt,
    compactDecrypt,
    FlattenedEncrypt,
    flattenedDecrypt,
    GeneralEncrypt,
    generalDecrypt,

    // JWT
    SignJWT,
    jwtVerify,
    EncryptJWT,
    jwtDecrypt,
    UnsecuredJWT,
    decodeJwt,
    decodeProtectedHeader,

    // Keys
    generateKeyPair,
    generateSecret,
    exportJWK,
    importJWK,
    exportSPKI,
    importSPKI,
    exportPKCS8,
    importPKCS8,
    importX509,

    // JWK and JWKS
    calculateJwkThumbprint,
    calculateJwkThumbprintUri,
    createLocalJWKSet,
    createRemoteJWKSet,
    EmbeddedJWK,

    // Utilities
    base64url,
    errors,
  } = jose;

  const message = encoder.encode(
    'The British are coming! This message is protected with JOSE.'
  );

  /*
   * JOSE uses the RFC algorithm identifier "ML-DSA-65".
   */
  const SIGNATURE_ALGORITHM = 'ML-DSA-65';
  const SIGNING_KEY_ID = 'pqc-signing-key-1';

  section('1. Generate an ML-DSA-65 post-quantum signing key pair');

  const {
    publicKey: signingPublicKey,
    privateKey: signingPrivateKey,
  } = await generateKeyPair(SIGNATURE_ALGORITHM, {
    /*
     * extractable: true is needed for the export examples below.
     * Production applications should only make keys extractable when needed.
     */
    extractable: true,
  });

  console.log('Public key type:', signingPublicKey.type);
  console.log('Private key type:', signingPrivateKey.type);

  section('2. Export and import JSON Web Keys');

  const publicJwk = await exportJWK(signingPublicKey);
  const privateJwk = await exportJWK(signingPrivateKey);

  /*
   * These optional JWK properties help key selection when the key appears
   * inside a JWKS.
   */
  publicJwk.alg = SIGNATURE_ALGORITHM;
  publicJwk.use = 'sig';
  publicJwk.kid = SIGNING_KEY_ID;

  privateJwk.alg = SIGNATURE_ALGORITHM;
  privateJwk.use = 'sig';
  privateJwk.kid = SIGNING_KEY_ID;

  console.log('Public JWK:', preview(publicJwk, 500));
  console.log('Private JWK contains private data:', Object.keys(privateJwk).length > Object.keys(publicJwk).length);

  const importedPublicKey = await importJWK(
    publicJwk,
    SIGNATURE_ALGORITHM
  );

  const importedPrivateKey = await importJWK(
    privateJwk,
    SIGNATURE_ALGORITHM
  );

  console.log('Imported public key type:', importedPublicKey.type);
  console.log('Imported private key type:', importedPrivateKey.type);

  section('3. Export and import SPKI and PKCS#8 PEM keys');

  const spkiPem = await exportSPKI(signingPublicKey);
  const pkcs8Pem = await exportPKCS8(signingPrivateKey);

  console.log('SPKI public key preview:');
  console.log(preview(spkiPem, 140));

  console.log('\nPKCS#8 private key preview:');
  console.log(preview(pkcs8Pem, 140));

  const publicKeyFromSpki = await importSPKI(
    spkiPem,
    SIGNATURE_ALGORITHM
  );

  const privateKeyFromPkcs8 = await importPKCS8(
    pkcs8Pem,
    SIGNATURE_ALGORITHM
  );

  console.log('SPKI import type:', publicKeyFromSpki.type);
  console.log('PKCS#8 import type:', privateKeyFromPkcs8.type);

  section('4. Calculate JWK thumbprint and thumbprint URI');

  const thumbprint = await calculateJwkThumbprint(publicJwk);
  const thumbprintUri = await calculateJwkThumbprintUri(publicJwk);

  console.log('JWK thumbprint:', thumbprint);
  console.log('JWK thumbprint URI:', thumbprintUri);

  section('5. Compact JWS signing and verification');

  const compactJws = await new CompactSign(message)
    .setProtectedHeader({
      alg: SIGNATURE_ALGORITHM,
      kid: SIGNING_KEY_ID,
      typ: 'example+jws',
    })
    .sign(signingPrivateKey);

  console.log('Compact JWS:', preview(compactJws, 220));

  const compactJwsResult = await compactVerify(
    compactJws,
    signingPublicKey
  );

  console.log(
    'Verified payload:',
    bytesToText(compactJwsResult.payload)
  );

  console.log(
    'Protected header:',
    compactJwsResult.protectedHeader
  );

  section('6. Flattened JSON JWS signing and verification');

  const flattenedJws = await new FlattenedSign(message)
    .setProtectedHeader({
      alg: SIGNATURE_ALGORITHM,
      kid: SIGNING_KEY_ID,
    })
    .setUnprotectedHeader({
      example: 'unprotected JWS header',
    })
    .sign(signingPrivateKey);

  console.log('Flattened JWS:', preview(flattenedJws, 500));

  const flattenedJwsResult = await flattenedVerify(
    flattenedJws,
    signingPublicKey
  );

  console.log(
    'Verified payload:',
    bytesToText(flattenedJwsResult.payload)
  );

  section('7. General JSON JWS with multiple signatures');

  const secondSigningKeyPair = await generateKeyPair(
    SIGNATURE_ALGORITHM
  );

  const generalSigner = new GeneralSign(message);

  generalSigner
    .addSignature(signingPrivateKey)
    .setProtectedHeader({
      alg: SIGNATURE_ALGORITHM,
      kid: SIGNING_KEY_ID,
    });

  generalSigner
    .addSignature(secondSigningKeyPair.privateKey)
    .setProtectedHeader({
      alg: SIGNATURE_ALGORITHM,
      kid: 'pqc-signing-key-2',
    });

  const generalJws = await generalSigner.sign();

  console.log(
    'Number of signatures:',
    generalJws.signatures.length
  );

  const generalJwsResult = await generalVerify(
    generalJws,
    secondSigningKeyPair.publicKey
  );

  console.log(
    'Verified using the second public key:',
    bytesToText(generalJwsResult.payload)
  );

  section('8. Sign and verify a JWT with ML-DSA-65');

  const issuer = 'https://issuer.example';
  const audience = 'https://api.example';
  const subject = 'user-123';

  const signedJwt = await new SignJWT({
    role: 'administrator',
    example: 'post-quantum signed JWT',
  })
    .setProtectedHeader({
      alg: SIGNATURE_ALGORITHM,
      kid: SIGNING_KEY_ID,
      typ: 'JWT',
    })
    .setIssuer(issuer)
    .setAudience(audience)
    .setSubject(subject)
    .setIssuedAt()
    .setNotBefore('0s')
    .setExpirationTime('2h')
    .setJti('example-token-id-1')
    .sign(signingPrivateKey);

  console.log('Signed JWT:', preview(signedJwt, 250));

  const signedJwtResult = await jwtVerify(
    signedJwt,
    signingPublicKey,
    {
      issuer,
      audience,
      algorithms: [SIGNATURE_ALGORITHM],
    }
  );

  console.log('Verified JWT payload:', signedJwtResult.payload);
  console.log(
    'Verified JWT header:',
    signedJwtResult.protectedHeader
  );

  section('9. Decode a JWT and its protected header without verifying it');

  /*
   * Decoding is not verification.
   * Never trust decoded values until jwtVerify() succeeds.
   */
  const decodedClaims = decodeJwt(signedJwt);
  const decodedHeader = decodeProtectedHeader(signedJwt);

  console.log('Decoded claims:', decodedClaims);
  console.log('Decoded header:', decodedHeader);

  section('10. Verify a JWT with a local JWKS');

  const localJwksDocument = {
    keys: [publicJwk],
  };

  const localJwks = createLocalJWKSet(localJwksDocument);

  const localJwksResult = await jwtVerify(
    signedJwt,
    localJwks,
    {
      issuer,
      audience,
      algorithms: [SIGNATURE_ALGORITHM],
    }
  );

  console.log(
    'Local JWKS verification subject:',
    localJwksResult.payload.sub
  );

  section('11. Verify a JWS using an embedded public JWK');

  const embeddedJwkJws = await new CompactSign(message)
    .setProtectedHeader({
      alg: SIGNATURE_ALGORITHM,
      jwk: publicJwk,
    })
    .sign(signingPrivateKey);

  const embeddedJwkResult = await compactVerify(
    embeddedJwkJws,
    EmbeddedJWK
  );

  console.log(
    'Embedded JWK verified payload:',
    bytesToText(embeddedJwkResult.payload)
  );

  section('12. Verify a JWT using a remote JWKS');

  /*
   * This starts a tiny local HTTP server only for the example.
   * In a real application, createRemoteJWKSet() normally points to an
   * identity provider's HTTPS JWKS endpoint.
   */
  const jwksServer = createServer((request, response) => {
    if (request.url === '/.well-known/jwks.json') {
      response.writeHead(200, {
        'content-type': 'application/json',
        'cache-control': 'public, max-age=60',
      });

      response.end(JSON.stringify(localJwksDocument));
      return;
    }

    response.writeHead(404);
    response.end('Not found');
  });

  await new Promise((resolve, reject) => {
    jwksServer.once('error', reject);
    jwksServer.listen(0, '127.0.0.1', resolve);
  });

  try {
    const address = jwksServer.address();

    if (!address || typeof address === 'string') {
      throw new Error('Could not determine the local JWKS server port.');
    }

    const remoteJwksUrl = new URL(
      `http://127.0.0.1:${address.port}/.well-known/jwks.json`
    );

    const remoteJwks = createRemoteJWKSet(remoteJwksUrl);

    const remoteJwksResult = await jwtVerify(
      signedJwt,
      remoteJwks,
      {
        issuer,
        audience,
        algorithms: [SIGNATURE_ALGORITHM],
      }
    );

    console.log('Remote JWKS URL:', remoteJwksUrl.href);
    console.log(
      'Remote JWKS verification subject:',
      remoteJwksResult.payload.sub
    );
  } finally {
    await new Promise((resolve, reject) => {
      jwksServer.close((error) => {
        if (error) {
          reject(error);
        } else {
          resolve();
        }
      });
    });
  }

  section('13. Generate a symmetric encryption key');

  /*
   * A256GCM is the content-encryption algorithm.
   * With "alg": "dir", the symmetric key is used directly.
   */
  const encryptionSecret = await generateSecret(
    'A256GCM',
    {
      extractable: true,
    }
  );

  const secretJwk = await exportJWK(encryptionSecret);
  secretJwk.alg = 'A256GCM';
  secretJwk.use = 'enc';
  secretJwk.kid = 'symmetric-encryption-key-1';

  console.log('Symmetric secret JWK:', secretJwk);

  const importedEncryptionSecret = await importJWK(
    secretJwk,
    'A256GCM'
  );

  console.log(
    'Imported encryption secret type:',
    importedEncryptionSecret.type
  );

  section('14. Compact JWE encryption and decryption');

  const compactJwe = await new CompactEncrypt(message)
    .setProtectedHeader({
      alg: 'dir',
      enc: 'A256GCM',
      typ: 'example+jwe',
    })
    .encrypt(encryptionSecret);

  console.log('Compact JWE:', preview(compactJwe, 250));

  const compactJweResult = await compactDecrypt(
    compactJwe,
    encryptionSecret
  );

  console.log(
    'Decrypted plaintext:',
    bytesToText(compactJweResult.plaintext)
  );

  console.log(
    'Protected header:',
    compactJweResult.protectedHeader
  );

  section('15. Flattened JSON JWE encryption and decryption');

  const flattenedJwe = await new FlattenedEncrypt(message)
    .setProtectedHeader({
      alg: 'dir',
      enc: 'A256GCM',
    })
    .setSharedUnprotectedHeader({
      example: 'shared unprotected JWE header',
    })
    .setAdditionalAuthenticatedData(
      encoder.encode('authenticated but not encrypted')
    )
    .encrypt(encryptionSecret);

  console.log('Flattened JWE:', preview(flattenedJwe, 600));

  const flattenedJweResult = await flattenedDecrypt(
    flattenedJwe,
    encryptionSecret
  );

  console.log(
    'Decrypted plaintext:',
    bytesToText(flattenedJweResult.plaintext)
  );

  console.log(
    'Additional authenticated data:',
    flattenedJweResult.additionalAuthenticatedData
      ? bytesToText(flattenedJweResult.additionalAuthenticatedData)
      : 'None'
  );

  section('16. General JSON JWE with multiple recipients');

  /*
   * General JWE supports multiple recipients.
   *
   * PQC MIGRATION STATUS – key-management algorithm
   * ─────────────────────────────────────────────────────────────────────────
   * The target algorithm for post-quantum key encapsulation in JOSE is
   * ML-KEM (FIPS 203 / CRYSTALS-Kyber), which will appear in JWE as the
   * algorithm identifiers defined in draft-ietf-jose-pqc-kem (IETF WG).
   *
   * As of the current `jose` package release, ML-KEM is NOT yet exposed as
   * a JWE key-management algorithm.  Therefore this example uses
   * RSA-OAEP-256 (a 2048-bit RSA key-wrap) solely to demonstrate the
   * multi-recipient JWE API shape.
   *
   * RSA-OAEP-256 is NOT post-quantum secure.  Risk factors:
   *   • 2048-bit RSA can be broken by a large-enough quantum computer
   *     running Shor's algorithm.
   *   • RSA-2048 provides ~112 bits of classical security; NIST recommends
   *     migrating away from RSA-2048 by 2030 (NIST SP 800-131Ar2).
   *
   * When `jose` adds ML-KEM support, the migration path is:
   *   1. Generate ML-KEM-768 key pairs alongside RSA key pairs.
   *   2. Add an ML-KEM recipient to every GeneralEncrypt operation
   *      (dual-recipient: one RSA, one ML-KEM) during the transition.
   *   3. Once all recipients can process ML-KEM, retire RSA recipients.
   *   4. Keep RSA decryption paths until all stored JWE objects have
   *      passed their retention period.
   *
   * Minimum RSA modulus for new RSA-OAEP-256 keys until migration:
   *   Use modulusLength: 4096 to reach ~140 bits classical security.
   *   The 2048-bit keys below are retained only for demonstration speed.
   * ─────────────────────────────────────────────────────────────────────────
   */
  const rsaRecipient1 = await generateKeyPair(
    'RSA-OAEP-256',
    {
      /*
       * NOTE: Use modulusLength: 4096 in production until ML-KEM
       * is available.  2048 is used here only for demo speed.
       */
      modulusLength: 2048,
    }
  );

  const rsaRecipient2 = await generateKeyPair(
    'RSA-OAEP-256',
    {
      modulusLength: 2048,
    }
  );

  const generalEncrypter = new GeneralEncrypt(message)
    .setProtectedHeader({
      enc: 'A256GCM',
      typ: 'example+general-jwe',
    });

  generalEncrypter
    .addRecipient(rsaRecipient1.publicKey)
    .setUnprotectedHeader({
      alg: 'RSA-OAEP-256',
      kid: 'recipient-1',
    });

  generalEncrypter
    .addRecipient(rsaRecipient2.publicKey)
    .setUnprotectedHeader({
      alg: 'RSA-OAEP-256',
      kid: 'recipient-2',
    });

  const generalJwe = await generalEncrypter.encrypt();

  console.log(
    'Number of recipients:',
    generalJwe.recipients.length
  );

  const generalJweResult = await generalDecrypt(
    generalJwe,
    rsaRecipient2.privateKey
  );

  console.log(
    'Second recipient decrypted:',
    bytesToText(generalJweResult.plaintext)
  );

  section('17. Create and decrypt an encrypted JWT');

  const encryptedJwt = await new EncryptJWT({
    role: 'administrator',
    confidential: true,
  })
    .setProtectedHeader({
      alg: 'dir',
      enc: 'A256GCM',
      typ: 'JWT',
    })
    .setIssuer(issuer)
    .setAudience(audience)
    .setSubject(subject)
    .setIssuedAt()
    .setExpirationTime('2h')
    .encrypt(encryptionSecret);

  console.log('Encrypted JWT:', preview(encryptedJwt, 250));

  const encryptedJwtResult = await jwtDecrypt(
    encryptedJwt,
    encryptionSecret,
    {
      issuer,
      audience,
      keyManagementAlgorithms: ['dir'],
      contentEncryptionAlgorithms: ['A256GCM'],
    }
  );

  console.log(
    'Decrypted JWT payload:',
    encryptedJwtResult.payload
  );

  console.log(
    'Encrypted JWT header:',
    encryptedJwtResult.protectedHeader
  );

  section('18. Create and decode an unsecured JWT');

  /*
   * Unsecured JWTs use "alg": "none".
   * They provide no integrity or authenticity protection.
   * This is included only to demonstrate the API.
   */
  const unsecuredJwt = new UnsecuredJWT({
    example: 'This token is not signed.',
  })
    .setIssuer(issuer)
    .setSubject(subject)
    .setIssuedAt()
    .setExpirationTime('5m')
    .encode();

  console.log('Unsecured JWT:', unsecuredJwt);

  const unsecuredJwtResult = UnsecuredJWT.decode(
    unsecuredJwt
  );

  console.log(
    'Decoded unsecured JWT:',
    unsecuredJwtResult
  );

  section('19. Base64URL encoding and decoding');

  const base64urlEncoded = base64url.encode(
    'Hello from JOSE'
  );

  const base64urlDecoded = decoder.decode(
    base64url.decode(base64urlEncoded)
  );

  console.log('Encoded:', base64urlEncoded);
  console.log('Decoded:', base64urlDecoded);

  section('20. JOSE error handling');

  /*
   * Change one character in the signature section of the compact JWS.
   */
  const compactJwsParts = compactJws.split('.');
  const signature = compactJwsParts[2];

  const replacement =
    signature.at(-1) === 'A' ? 'B' : 'A';

  compactJwsParts[2] =
    `${signature.slice(0, -1)}${replacement}`;

  const tamperedJws = compactJwsParts.join('.');

  try {
    await compactVerify(
      tamperedJws,
      signingPublicKey
    );

    console.log(
      'Unexpected: tampered signature was accepted.'
    );
  } catch (error) {
    if (error instanceof errors.JOSEError) {
      console.log('Caught JOSE error:', error.code);
      console.log('Message:', error.message);
    } else {
      throw error;
    }
  }

  section('21. X.509 certificate import helper');

  /*
   * The jose package imports an existing X.509 certificate but does not
   * create certificates.
   *
   * Call this helper with a PEM certificate whose public-key algorithm
   * matches the supplied JOSE algorithm.
   *
   * Example:
   *
   *   const publicKey = await importCertificate(
   *     certificatePem,
   *     'RS256'
   *   );
   */
  async function importCertificate(
    certificatePem,
    algorithm
  ) {
    if (
      typeof certificatePem !== 'string' ||
      !certificatePem.includes(
        '-----BEGIN CERTIFICATE-----'
      )
    ) {
      throw new TypeError(
        'certificatePem must be a PEM-encoded X.509 certificate.'
      );
    }

    return importX509(certificatePem, algorithm);
  }

  console.log(
    'X.509 helper created:',
    typeof importCertificate === 'function'
  );

  section('All examples completed successfully');
}

main().catch((error) => {
  console.error('\nThe JOSE examples failed.');

  if (
    error &&
    typeof error === 'object' &&
    'code' in error
  ) {
    console.error('Error code:', error.code);
  }

  console.error(error);

  console.error(
    '\nCheck that you installed `jose` and are using a Node.js version with ML-DSA support:'
  );

  console.error('  npm install jose');
  console.error('  node --version');
  console.error('  node jose-all-examples.js');

  process.exitCode = 1;
});
