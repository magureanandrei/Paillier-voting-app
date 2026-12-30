// Browser-side Paillier encryption (public key operations only).
//
// The browser never needs the private key: it encrypts the vote with the public
// key, and only the encrypted numbers leave the page. Uses native BigInt, and
// crypto.getRandomValues for randomness (works over plain http as well as https).
//
// Mirrors backend/app/paillier.py:  c = (1 + m*n) * r^n  mod n^2

export interface PublicKey {
  n: bigint;
  nSq: bigint;
}

export function fromHex(hex: string): bigint {
  return BigInt("0x" + hex);
}

export function toHex(x: bigint): string {
  return x.toString(16);
}

export function publicKeyFromHex(nHex: string): PublicKey {
  const n = fromHex(nHex);
  return { n, nSq: n * n };
}

// Square-and-multiply modular exponentiation.
export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function gcd(a: bigint, b: bigint): bigint {
  while (b !== 0n) {
    [a, b] = [b, a % b];
  }
  return a;
}

// Uniform random integer in [0, max), by rejection sampling.
function randomBelow(max: bigint): bigint {
  const bits = max.toString(2).length;
  const bytes = Math.ceil(bits / 8);
  const excess = BigInt(bytes * 8 - bits);
  const buf = new Uint8Array(bytes);
  for (;;) {
    crypto.getRandomValues(buf);
    let x = 0n;
    for (const byte of buf) x = (x << 8n) | BigInt(byte);
    x >>= excess; // drop surplus bits so rejections stay rare
    if (x < max) return x;
  }
}

// Random r in [1, n) coprime with n.
function randomUnit(n: bigint): bigint {
  for (;;) {
    const r = randomBelow(n - 1n) + 1n;
    if (gcd(r, n) === 1n) return r;
  }
}

export function encrypt(pk: PublicKey, m: bigint): bigint {
  if (m < 0n || m >= pk.n)
    throw new RangeError("plaintext must satisfy 0 <= m < n");
  const gM = (1n + m * pk.n) % pk.nSq;
  const rN = modPow(randomUnit(pk.n), pk.n, pk.nSq);
  return (gM * rN) % pk.nSq;
}

// Enc(a), Enc(b) -> Enc(a + b)
export function add(pk: PublicKey, c1: bigint, c2: bigint): bigint {
  return (c1 * c2) % pk.nSq;
}

// One ciphertext per option: Enc(1) for the chosen option, Enc(0) for the others.
// Returns hex strings, ready to send as JSON.
export function encryptBallot(
  pk: PublicKey,
  optionCount: number,
  chosenIndex: number,
): string[] {
  if (
    !Number.isInteger(chosenIndex) ||
    chosenIndex < 0 ||
    chosenIndex >= optionCount
  ) {
    throw new RangeError("chosenIndex out of range");
  }
  return Array.from({ length: optionCount }, (_, i) =>
    toHex(encrypt(pk, i === chosenIndex ? 1n : 0n)),
  );
}
