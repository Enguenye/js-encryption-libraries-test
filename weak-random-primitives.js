/**
 * weak-random-primitives.js
 *
 * Demonstrates examples relevant to:
 *
 * random/
 *   math-random.rules.ts
 *   weak-prng.rules.ts
 *
 * Includes:
 *
 * Math.random():
 *   - Random floating-point value
 *   - Random integer
 *   - Random array element
 *   - Random token
 *   - Random identifier
 *   - Random password-like value
 *
 * Weak PRNG examples:
 *   - Linear Congruential Generator (LCG)
 *   - xorshift32
 *   - Timestamp-seeded PRNG
 *   - Predictable counter-based values
 *
 * IMPORTANT:
 *
 * These examples are intentionally insecure.
 *
 * Math.random() and these PRNGs must NOT be used for:
 *
 *   - Cryptographic keys
 *   - Password reset tokens
 *   - Session identifiers
 *   - Authentication tokens
 *   - IVs / nonces where unpredictability is required
 *   - Security-sensitive secrets
 *
 * Run:
 *
 *   node weak-random-primitives.js
 */

'use strict';


/* ========================================================================== */
/* HELPERS                                                                    */
/* ========================================================================== */

function section(title) {
  console.log(`\n${'='.repeat(72)}`);
  console.log(title);
  console.log('='.repeat(72));
}


/* ========================================================================== */
/* 1. Math.random()                                                           */
/* ========================================================================== */

function testMathRandom() {
  section('1. Math.random()');

  /*
   * Math.random() returns a floating-point number:
   *
   *   0 <= value < 1
   *
   * It is NOT cryptographically secure.
   */
  const randomFloat = Math.random();

  console.log(
    'Random float:',
    randomFloat
  );


  /*
   * Generate an integer from 0 to 99.
   */
  const randomInteger =
    Math.floor(
      Math.random() * 100
    );

  console.log(
    'Random integer 0-99:',
    randomInteger
  );


  /*
   * Generate an integer within a range.
   */
  function randomIntegerBetween(
    min,
    max
  ) {
    return Math.floor(
      Math.random() *
        (max - min + 1)
    ) + min;
  }

  console.log(
    'Random integer 10-20:',
    randomIntegerBetween(
      10,
      20
    )
  );


  /*
   * Select a random item from an array.
   */
  const algorithms = [
    'AES',
    'RSA',
    'SHA-256',
    'Ed25519',
    'ML-KEM',
  ];

  const randomAlgorithm =
    algorithms[
      Math.floor(
        Math.random() *
          algorithms.length
      )
    ];

  console.log(
    'Random array element:',
    randomAlgorithm
  );


  /*
   * Random Boolean.
   */
  const randomBoolean =
    Math.random() < 0.5;

  console.log(
    'Random Boolean:',
    randomBoolean
  );
}


/* ========================================================================== */
/* 2. Math.random() used for token generation                                 */
/* ========================================================================== */

function testMathRandomTokens() {
  section(
    '2. Math.random() token generation'
  );

  /*
   * INSECURE TOKEN EXAMPLE.
   *
   * Math.random() should not be used for
   * authentication or security tokens.
   */
  function insecureToken(
    length = 32
  ) {
    const alphabet =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZ' +
      'abcdefghijklmnopqrstuvwxyz' +
      '0123456789';

    let token = '';

    for (
      let i = 0;
      i < length;
      i++
    ) {
      const index =
        Math.floor(
          Math.random() *
            alphabet.length
        );

      token += alphabet[index];
    }

    return token;
  }

  console.log(
    'Insecure token:',
    insecureToken()
  );


  /*
   * Another common weak pattern:
   *
   * Convert Math.random() directly to
   * hexadecimal or base36.
   */
  const weakHexToken =
    Math.random()
      .toString(16)
      .slice(2);

  console.log(
    'Weak hexadecimal token:',
    weakHexToken
  );


  const weakBase36Token =
    Math.random()
      .toString(36)
      .slice(2);

  console.log(
    'Weak Base36 token:',
    weakBase36Token
  );
}


/* ========================================================================== */
/* 3. Math.random() identifier                                                */
/* ========================================================================== */

function testRandomIdentifiers() {
  section(
    '3. Weak random identifiers'
  );

  /*
   * Weak identifier based only on Math.random().
   */
  const id =
    Math.random()
      .toString(36)
      .substring(2, 10);

  console.log(
    'Weak random ID:',
    id
  );


  /*
   * Timestamp + Math.random()
   *
   * This may look stronger, but it is still
   * predictable and should not be treated as
   * cryptographically secure.
   */
  const timestampId =
    `${Date.now()}-${Math.random()
      .toString(36)
      .slice(2)}`;

  console.log(
    'Timestamp + random ID:',
    timestampId
  );
}


/* ========================================================================== */
/* 4. Weak password generation                                                */
/* ========================================================================== */

function testWeakPasswordGeneration() {
  section(
    '4. Weak password generation'
  );

  const characters =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ' +
    'abcdefghijklmnopqrstuvwxyz' +
    '0123456789' +
    '!@#$%^&*';

  function weakPassword(
    length = 16
  ) {
    let password = '';

    for (
      let i = 0;
      i < length;
      i++
    ) {
      password +=
        characters[
          Math.floor(
            Math.random() *
              characters.length
          )
        ];
    }

    return password;
  }

  /*
   * This looks like a password generator,
   * but Math.random() makes it unsuitable
   * for security-sensitive password creation.
   */
  console.log(
    'Weak generated password:',
    weakPassword()
  );
}


/* ========================================================================== */
/* 5. Linear Congruential Generator                                           */
/* ========================================================================== */

/**
 * A Linear Congruential Generator (LCG).
 *
 * Formula:
 *
 *   X(n+1) =
 *     (a * X(n) + c) mod m
 *
 * LCGs are deterministic and predictable.
 */
class LinearCongruentialGenerator {

  constructor(seed) {
    this.state =
      seed >>> 0;

    /*
     * Common 32-bit LCG parameters.
     */
    this.a = 1664525;
    this.c = 1013904223;
    this.m = 2 ** 32;
  }


  nextInteger() {
    this.state =
      (
        (
          this.a *
          this.state
        ) +
        this.c
      ) >>> 0;

    return this.state;
  }


  nextFloat() {
    return (
      this.nextInteger() /
      this.m
    );
  }
}


function testLcg() {
  section(
    '5. Weak PRNG: Linear Congruential Generator'
  );

  const seed = 123456;

  const prng =
    new LinearCongruentialGenerator(
      seed
    );

  console.log(
    'Seed:',
    seed
  );

  for (
    let i = 0;
    i < 5;
    i++
  ) {
    console.log(
      `LCG value ${i + 1}:`,
      prng.nextInteger()
    );
  }


  /*
   * Same seed = exact same sequence.
   */
  const first =
    new LinearCongruentialGenerator(
      seed
    );

  const second =
    new LinearCongruentialGenerator(
      seed
    );

  console.log(
    'Same seed generates same output:',
    first.nextInteger() ===
      second.nextInteger()
  );
}


/* ========================================================================== */
/* 6. xorshift32                                                              */
/* ========================================================================== */

/**
 * xorshift32
 *
 * Fast and useful for simulations,
 * but NOT cryptographically secure.
 */
class XorShift32 {

  constructor(seed) {
    this.state =
      seed >>> 0;

    /*
     * xorshift requires a non-zero state.
     */
    if (this.state === 0) {
      this.state = 1;
    }
  }


  nextInteger() {
    let x = this.state;

    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;

    this.state =
      x >>> 0;

    return this.state;
  }


  nextFloat() {
    return (
      this.nextInteger() /
      2 ** 32
    );
  }
}


function testXorShift() {
  section(
    '6. Weak PRNG: xorshift32'
  );

  const seed = 987654321;

  const prng =
    new XorShift32(
      seed
    );

  console.log(
    'Seed:',
    seed
  );

  for (
    let i = 0;
    i < 5;
    i++
  ) {
    console.log(
      `xorshift32 value ${i + 1}:`,
      prng.nextInteger()
    );
  }


  const first =
    new XorShift32(seed);

  const second =
    new XorShift32(seed);

  console.log(
    'Same seed generates same sequence:',
    first.nextInteger() ===
      second.nextInteger()
  );
}


/* ========================================================================== */
/* 7. Timestamp-seeded PRNG                                                   */
/* ========================================================================== */

function testTimestampSeed() {
  section(
    '7. Weak PRNG: timestamp seed'
  );

  /*
   * Date.now() is predictable within a
   * relatively small time window.
   */
  const seed =
    Date.now() >>> 0;

  const prng =
    new LinearCongruentialGenerator(
      seed
    );

  console.log(
    'Timestamp seed:',
    seed
  );

  console.log(
    'Generated value:',
    prng.nextInteger()
  );


  /*
   * Example of a weak session-like token.
   *
   * This is insecure because an attacker
   * who knows approximately when it was
   * generated can guess nearby seeds.
   */
  const weakSessionToken =
    prng
      .nextInteger()
      .toString(16);

  console.log(
    'Weak session-like token:',
    weakSessionToken
  );
}


/* ========================================================================== */
/* 8. Predictable counter                                                     */
/* ========================================================================== */

function testCounterRandomness() {
  section(
    '8. Predictable counter-based values'
  );

  let counter = 1000;

  function nextId() {
    return counter++;
  }

  console.log(
    'Generated ID:',
    nextId()
  );

  console.log(
    'Generated ID:',
    nextId()
  );

  console.log(
    'Generated ID:',
    nextId()
  );


  /*
   * Adding Math.random() does not necessarily
   * make predictable identifiers appropriate
   * for security-sensitive use.
   */
  function weakMixedId() {
    return (
      `${Date.now()}-` +
      `${counter++}-` +
      Math.floor(
        Math.random() *
          100000
      )
    );
  }

  console.log(
    'Weak mixed ID:',
    weakMixedId()
  );
}


/* ========================================================================== */
/* 9. Seed predictability                                                     */
/* ========================================================================== */

function testPredictableSeeds() {
  section(
    '9. Predictable PRNG seeds'
  );

  const predictableSeeds = [
    0,
    1,
    12345,
    2026,
    Date.now() >>> 0,
  ];

  for (
    const seed of predictableSeeds
  ) {
    const generator =
      new LinearCongruentialGenerator(
        seed
      );

    console.log(
      `Seed ${seed}:`,
      generator.nextInteger()
    );
  }

  /*
   * A PRNG is deterministic.
   *
   * Anyone who learns or guesses the seed
   * can reconstruct the output sequence.
   */
}


/* ========================================================================== */
/* 10. Demonstrating deterministic output                                     */
/* ========================================================================== */

function testDeterminism() {
  section(
    '10. Deterministic PRNG output'
  );

  const seed = 42;

  const generatorOne =
    new XorShift32(seed);

  const generatorTwo =
    new XorShift32(seed);

  const sequenceOne = [];
  const sequenceTwo = [];

  for (
    let i = 0;
    i < 5;
    i++
  ) {
    sequenceOne.push(
      generatorOne.nextInteger()
    );

    sequenceTwo.push(
      generatorTwo.nextInteger()
    );
  }

  console.log(
    'Sequence 1:',
    sequenceOne
  );

  console.log(
    'Sequence 2:',
    sequenceTwo
  );

  console.log(
    'Sequences identical:',
    JSON.stringify(
      sequenceOne
    ) ===
      JSON.stringify(
        sequenceTwo
      )
  );
}


/* ========================================================================== */
/* MAIN                                                                       */
/* ========================================================================== */

function main() {
  testMathRandom();

  testMathRandomTokens();

  testRandomIdentifiers();

  testWeakPasswordGeneration();

  testLcg();

  testXorShift();

  testTimestampSeed();

  testCounterRandomness();

  testPredictableSeeds();

  testDeterminism();

  section(
    'All weak-randomness examples completed'
  );

  console.log(
    '\nIMPORTANT: These examples intentionally demonstrate insecure randomness.'
  );

  console.log(
    'Do not use Math.random(), LCG, xorshift, counters, or predictable seeds for cryptographic purposes.'
  );
}


try {
  main();
} catch (error) {
  console.error(
    '\nWeak-randomness example failed:'
  );

  console.error(error);

  process.exitCode = 1;
}
