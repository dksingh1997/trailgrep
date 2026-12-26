"""A throwaway RSA key for tests, made with the standard library only.

`service_account_key()` returns a Google service-account key file (as a dict) whose
private key is a real 1024-bit RSA key generated here from a fixed seed, so the tests
are repeatable and no key material is stored in the repository. The key protects
nothing: it exists to check that signatures made by `trailgrep.collect.google_auth`
verify.
"""

import base64
import random

_SMALL_PRIMES = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71]
_cache = {}


def _is_prime(number, rng):
    if number < 2:
        return False
    for prime in _SMALL_PRIMES:
        if number % prime == 0:
            return number == prime
    odd, twos = number - 1, 0
    while odd % 2 == 0:
        odd //= 2
        twos += 1
    for _ in range(24):  # Miller-Rabin
        witness = pow(rng.randrange(2, number - 1), odd, number)
        if witness in (1, number - 1):
            continue
        for _ in range(twos - 1):
            witness = pow(witness, 2, number)
            if witness == number - 1:
                break
        else:
            return False
    return True


def _prime(bits, rng):
    while True:
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime(candidate, rng):
            return candidate


def _der(tag, content):
    size = len(content)
    if size < 0x80:
        head = bytes([size])
    else:
        raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
        head = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + head + content


def _integer(value):
    raw = value.to_bytes(value.bit_length() // 8 + 1, "big")  # a leading zero keeps it positive
    return _der(0x02, raw)


def rsa_numbers(seed=20261224, bits=1024):
    """`(n, e, d, p, q, dp, dq, qinv)` of a key generated from `seed`."""
    if (seed, bits) not in _cache:
        rng = random.Random(seed)
        exponent = 65537
        while True:
            p, q = _prime(bits // 2, rng), _prime(bits // 2, rng)
            if p == q or (p - 1) % exponent == 0 or (q - 1) % exponent == 0:
                continue
            if p < q:
                p, q = q, p
            modulus = p * q
            if modulus.bit_length() == bits:
                break
        private = pow(exponent, -1, (p - 1) * (q - 1)) if hasattr(int, "bit_count") \
            else _inverse(exponent, (p - 1) * (q - 1))
        _cache[(seed, bits)] = (modulus, exponent, private, p, q, private % (p - 1),
                                private % (q - 1), _inverse(q, p))
    return _cache[(seed, bits)]


def _inverse(value, modulus):
    """Modular inverse by the extended Euclidean algorithm (Python 3.9 has no pow(-1)
    for every build this runs on)."""
    old_r, r = value % modulus, modulus
    old_s, s = 1, 0
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    return old_s % modulus


def private_key_pem(seed=20261224, pkcs1=False):
    numbers = rsa_numbers(seed)
    key = _der(0x30, _integer(0) + b"".join(_integer(number) for number in numbers))
    if pkcs1:
        label = "RSA PRIVATE KEY"
    else:
        algorithm = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")) + _der(0x05, b""))
        key = _der(0x30, _integer(0) + algorithm + _der(0x04, key))
        label = "PRIVATE KEY"
    text = base64.b64encode(key).decode("ascii")
    lines = [text[start:start + 64] for start in range(0, len(text), 64)]
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label, "\n".join(lines), label)


def service_account_key(seed=20261224):
    """A service-account key file as Google's console downloads it, with a test key."""
    return {
        "type": "service_account",
        "project_id": "example-project",
        "private_key_id": "0123456789abcdef0123456789abcdef01234567",
        "private_key": private_key_pem(seed),
        "client_email": "trailgrep-reader@example-project.iam.gserviceaccount.com",
        "client_id": "100000000000000000001",
        "token_uri": "https://oauth2.googleapis.com/token",
    }
