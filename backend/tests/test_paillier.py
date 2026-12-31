import secrets

import pytest

from app.paillier import (
    PrivateKey,
    PublicKey,
    generate_keypair,
    generate_prime,
    is_probable_prime,
)


@pytest.fixture(scope="module")
def keys():
    # 512 bits keeps the tests fast. The app itself uses 2048.
    return generate_keypair(512)


# ---- Miller-Rabin -----------------------------------------------------------


def test_miller_rabin_primes():
    for p in [2, 3, 5, 97, 7919, 104729, 2**61 - 1, 2**89 - 1]:
        assert is_probable_prime(p)


def test_miller_rabin_composites():
    for c in [0, 1, 4, 100, 7917, 104730, 2**61 + 1]:
        assert not is_probable_prime(c)


def test_miller_rabin_carmichael_numbers():
    # Composite numbers that fool the plain Fermat test.
    for c in [561, 1105, 1729, 2465, 2821, 6601, 8911, 41041, 825265]:
        assert not is_probable_prime(c)


def test_generate_prime_size_and_primality():
    p = generate_prime(128)
    assert p.bit_length() == 128
    assert is_probable_prime(p)


# ---- Keys -------------------------------------------------------------------


def test_modulus_has_requested_size():
    public, _ = generate_keypair(256)
    assert public.n.bit_length() == 256


def test_invalid_key_size():
    with pytest.raises(ValueError):
        generate_keypair(15)
    with pytest.raises(ValueError):
        generate_keypair(257)


# ---- Encrypt / decrypt ----------------------------------------------------------


def test_roundtrip(keys):
    public, private = keys
    for m in [0, 1, 2, 42, 10**9, public.n - 1]:
        assert private.decrypt(public.encrypt(m)) == m


def test_encryption_is_probabilistic(keys):
    public, private = keys
    c1, c2 = public.encrypt(1), public.encrypt(1)
    assert c1 != c2
    assert private.decrypt(c1) == private.decrypt(c2) == 1


def test_plaintext_out_of_range(keys):
    public, _ = keys
    with pytest.raises(ValueError):
        public.encrypt(-1)
    with pytest.raises(ValueError):
        public.encrypt(public.n)


def test_wrong_key_does_not_decrypt(keys):
    public, _ = keys
    _, other_private = generate_keypair(512)
    ciphertext = public.encrypt(7)
    try:
        result = other_private.decrypt(ciphertext)
    except ValueError:
        # The other key has a smaller modulus and rejects the ciphertext as out of range.
        # That is also a failure to decrypt, so it counts as correct behaviour.
        return
    assert result != 7


# ---- Homomorphic properties --------------------------------------------------


def test_addition(keys):
    public, private = keys
    for _ in range(20):
        a, b = secrets.randbelow(10**6), secrets.randbelow(10**6)
        c = public.add(public.encrypt(a), public.encrypt(b))
        assert private.decrypt(c) == a + b


def test_add_many(keys):
    public, private = keys
    values = [secrets.randbelow(1000) for _ in range(50)]
    total = public.add_many(public.encrypt(v) for v in values)
    assert private.decrypt(total) == sum(values)


def test_add_wraps_modulo_n(keys):
    public, private = keys
    c = public.add(public.encrypt(public.n - 1), public.encrypt(2))
    assert private.decrypt(c) == 1


def test_multiply_by_constant(keys):
    public, private = keys
    c = public.mul_const(public.encrypt(7), 6)
    assert private.decrypt(c) == 42


def test_rerandomize_changes_ciphertext_not_plaintext(keys):
    public, private = keys
    c = public.encrypt(5)
    c2 = public.rerandomize(c)
    assert c2 != c
    assert private.decrypt(c2) == 5


# ---- Serialization -----------------------------------------------------------


def test_key_serialization_roundtrip(keys):
    public, private = keys
    public2 = PublicKey.from_dict(public.to_dict())
    private2 = PrivateKey.from_dict(private.to_dict())
    assert public2 == public
    assert private2.decrypt(public2.encrypt(123)) == 123


# ---- The voting use case ------------------------------------------------------


def test_voting_tally_without_decrypting_individual_ballots(keys):
    public, private = keys
    options = 3
    # 30 voters: 14 vote option 0, 11 vote option 1, 5 vote option 2.
    choices = [0] * 14 + [1] * 11 + [2] * 5
    ballots = [
        [public.encrypt(1 if i == choice else 0) for i in range(options)]
        for choice in choices
    ]
    # The server multiplies ciphertexts per option. It never decrypts a ballot.
    encrypted_totals = [
        public.add_many(ballot[i] for ballot in ballots) for i in range(options)
    ]
    # Only the three totals are decrypted.
    assert [private.decrypt(t) for t in encrypted_totals] == [14, 11, 5]


def test_weighted_votes(keys):
    public, private = keys
    # Voter A has weight 3, voter B has weight 1; both vote for the same option.
    a = public.mul_const(public.encrypt(1), 3)
    b = public.mul_const(public.encrypt(1), 1)
    assert private.decrypt(public.add(a, b)) == 4


def test_realistic_key_size_works():
    public, private = generate_keypair(2048)
    assert public.n.bit_length() == 2048
    c = public.add(public.encrypt(1), public.encrypt(1))
    assert private.decrypt(c) == 2