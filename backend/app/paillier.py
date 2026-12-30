"""Paillier cryptosystem, implemented from scratch.

Only the Python standard library is used: ``secrets`` for randomness and the
built-in big integers (``pow(x, e, n)`` does modular exponentiation).

Overview
--------
Key generation   pick primes p, q;  n = p*q;  lambda = lcm(p-1, q-1);  g = n + 1
Encrypt          c = g^m * r^n  mod n^2         (r random, gcd(r, n) = 1)
Decrypt          m = L(c^lambda mod n^2) * mu mod n,   L(x) = (x - 1) / n

Homomorphic properties (these are what make it useful for voting):
    Enc(a) * Enc(b) mod n^2  =  Enc(a + b)      -> add()
    Enc(a) ^ k      mod n^2  =  Enc(k * a)      -> mul_const()
    Enc(a) * Enc(0) mod n^2  =  a fresh-looking Enc(a)  -> rerandomize()
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from math import gcd

# ---------------------------------------------------------------------------
# Prime generation (Miller-Rabin)
# ---------------------------------------------------------------------------

_SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149,
    151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229,
]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin primality test.

    A composite number passes one round with probability at most 1/4, so
    40 rounds give an error probability below 2^-80.
    """
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Write n - 1 = 2^s * d with d odd.
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # a in [2, n-2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # a is a witness: n is composite
    return True


def generate_prime(bits: int) -> int:
    """Random prime with exactly `bits` bits."""
    if bits < 8:
        raise ValueError("bits must be at least 8")
    while True:
        # Set the top two bits (so p*q has the full length) and the lowest bit (odd).
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PublicKey:
    """Public key: anyone holding it can encrypt and combine ciphertexts."""

    n: int

    @property
    def n_sq(self) -> int:
        return self.n * self.n

    @property
    def g(self) -> int:
        return self.n + 1

    # -- encryption ---------------------------------------------------------

    def _random_r(self) -> int:
        """Random r in [1, n) that is coprime with n."""
        while True:
            r = secrets.randbelow(self.n - 1) + 1
            if gcd(r, self.n) == 1:
                return r

    def encrypt(self, m: int) -> int:
        """Encrypt an integer 0 <= m < n. Same m gives a different c every time."""
        if not 0 <= m < self.n:
            raise ValueError("plaintext must satisfy 0 <= m < n")
        # Because g = n + 1, g^m mod n^2 = 1 + m*n (binomial theorem), so no
        # exponentiation is needed for that factor.
        g_m = (1 + m * self.n) % self.n_sq
        r_n = pow(self._random_r(), self.n, self.n_sq)
        return (g_m * r_n) % self.n_sq

    # -- homomorphic operations ----------------------------------------------

    def add(self, c1: int, c2: int) -> int:
        """Enc(a), Enc(b) -> Enc(a + b)."""
        return (c1 * c2) % self.n_sq

    def add_many(self, ciphertexts) -> int:
        """Combine any number of ciphertexts. Empty input gives Enc(0) without randomness (=1)."""
        total = 1
        for c in ciphertexts:
            total = (total * c) % self.n_sq
        return total

    def mul_const(self, c: int, k: int) -> int:
        """Enc(a), plain k -> Enc(k * a). Used for weighted votes."""
        if k < 0:
            raise ValueError("k must be non-negative")
        return pow(c, k, self.n_sq)

    def rerandomize(self, c: int) -> int:
        """Same plaintext, completely different-looking ciphertext."""
        return (c * self.encrypt(0)) % self.n_sq

    # -- serialization (big numbers do not fit in JSON numbers, so use hex) ----

    def to_dict(self) -> dict:
        return {"n": format(self.n, "x")}

    @classmethod
    def from_dict(cls, data: dict) -> "PublicKey":
        return cls(n=int(data["n"], 16))


@dataclass(frozen=True)
class PrivateKey:
    """Private key: needed to decrypt. Keep it away from the server."""

    public_key: PublicKey
    lam: int  # lambda = lcm(p-1, q-1)
    mu: int  # mu = lambda^-1 mod n

    def decrypt(self, c: int) -> int:
        n, n_sq = self.public_key.n, self.public_key.n_sq
        if not 0 < c < n_sq:
            raise ValueError("ciphertext out of range")
        x = pow(c, self.lam, n_sq)
        l_of_x = (x - 1) // n
        return (l_of_x * self.mu) % n

    def to_dict(self) -> dict:
        return {
            "n": format(self.public_key.n, "x"),
            "lambda": format(self.lam, "x"),
            "mu": format(self.mu, "x"),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PrivateKey":
        return cls(
            public_key=PublicKey(n=int(data["n"], 16)),
            lam=int(data["lambda"], 16),
            mu=int(data["mu"], 16),
        )


def generate_keypair(bits: int = 2048) -> tuple[PublicKey, PrivateKey]:
    """Generate a key pair whose modulus n has `bits` bits (p and q have bits/2 each)."""
    if bits < 16 or bits % 2:
        raise ValueError("bits must be even and at least 16")
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        n = p * q
        # Required for g = n + 1 to be valid. Holds automatically for equal-size
        # primes, but checking costs nothing.
        if gcd(n, (p - 1) * (q - 1)) != 1:
            continue
        lam = (p - 1) * (q - 1) // gcd(p - 1, q - 1)
        mu = pow(lam, -1, n)
        public = PublicKey(n=n)
        return public, PrivateKey(public_key=public, lam=lam, mu=mu)