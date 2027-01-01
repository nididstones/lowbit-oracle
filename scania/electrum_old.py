"""Old Electrum (1.x) deterministic wallet key sequence, ported from Electrum 1.9.8.

Source: https://github.com/spesmilo/electrum/tree/1.9.8
  lib/account.py: OldAccount.stretch_key / mpk_from_seed / get_sequence
  lib/wallet.py: OldWallet.init_seed (seed is the hex string, or mnemonic -> hex)

Old Electrum seed is a hex string (typically 32 hex chars = 128 bits, from a
12-word old Electrum mnemonic).  For hypothesis testing we accept arbitrary
seed bytes as the hex-string bytes the wallet would hash.

  stretched = SHA256(seed || oldseed) iterated 100,000 times
  secexp    = int(stretched)                       (mod n when used)
  mpk       = 64-byte uncompressed public key x||y of secexp
  seq(n, change) = int(SHA256(SHA256("%d:%d:" % (n, change) + mpk)))
  priv(n, change) = (secexp + seq(n, change)) mod n

We test the external receiving chain change=0 unless stated otherwise.
"""

from __future__ import annotations

import hashlib

from secp import SECP256K1_N, secp

STRETCH_ROUNDS = 100_000


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def double_sha256(b: bytes) -> bytes:
    return sha256(sha256(b))


def stretch_key(seed: bytes) -> int:
    """Port of OldAccount.stretch_key. seed is the raw bytes the code hashed.

    In Electrum 1.9.8 the stored seed is a hex ASCII string; pass that string's
    bytes here when reproducing a real wallet.
    """
    oldseed = seed
    for _ in range(STRETCH_ROUNDS):
        seed = sha256(seed + oldseed)
    return int.from_bytes(seed, "big")


def master_public_key(secexp: int) -> bytes:
    """64-byte x||y (what ecdsa's to_string() returned for OldAccount.mpk)."""
    return secp().pubkey(secexp % SECP256K1_N, compressed=False)[1:]


def sequence_number(n: int, for_change: int, mpk: bytes) -> int:
    prefix = f"{n}:{for_change}:".encode("ascii")
    return int.from_bytes(double_sha256(prefix + mpk), "big")


def private_key(secexp: int, mpk: bytes, n: int, for_change: int = 0) -> int:
    return (secexp + sequence_number(n, for_change, mpk)) % SECP256K1_N


class OldElectrumSequence:
    """Lazy sequence of old-Electrum keys for a seed.

    `seed_bytes` should be the bytes OldWallet stored as `seed` (ASCII hex for a
    real wallet, e.g. b"001122...").  For convenience, if you pass a str it is
    UTF-8 encoded verbatim.
    """

    def __init__(self, seed: bytes | str):
        self.seed = seed.encode("utf-8") if isinstance(seed, str) else bytes(seed)
        self.stretched = stretch_key(self.seed)
        self.secexp = self.stretched % SECP256K1_N
        self.mpk = master_public_key(self.secexp)
        self._cache: dict[tuple[int, int], int] = {}

    def key(self, n: int, for_change: int = 0) -> int:
        k = (n, for_change)
        if k not in self._cache:
            self._cache[k] = private_key(self.secexp, self.mpk, n, for_change)
        return self._cache[k]


def selftest() -> None:
    # Internal sanity here; the EXTERNAL vector (Electrum public test seed -> published address)
    # lives in test_harness.test_electrum_external_vector and dra69on selftest (v8.1).
    seq = OldElectrumSequence(b"00112233445566778899aabbccddeeff")
    k0 = seq.key(0, 0)
    k1 = seq.key(1, 0)
    assert 0 < k0 < SECP256K1_N and 0 < k1 < SECP256K1_N and k0 != k1
    assert seq.mpk == master_public_key(seq.secexp) and len(seq.mpk) == 64
    print(
        "Electrum 1.x port: internal consistency PASS; "
        f"mpk={seq.mpk.hex()[:16]}… k0={k0:064x}"[:130]
    )


if __name__ == "__main__":
    selftest()
