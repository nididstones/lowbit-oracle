"""BIP32 hierarchical deterministic wallet primitives (stdlib + libsecp256k1).

Tested against BIP-0032 test vector 1.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from secp import SECP256K1_N, secp

HARDENED = 0x80000000
XPRV_VERSION = bytes.fromhex("0488ade4")
XPUB_VERSION = bytes.fromhex("0488b21e")

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", sha256(data)).digest()


def b58encode_check(payload: bytes) -> str:
    data = payload + sha256(sha256(payload))[:4]
    n = int.from_bytes(data, "big")
    chars: list[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(B58_ALPHABET[rem])
    leading = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading + "".join(reversed(chars))


def ser32(i: int) -> bytes:
    return i.to_bytes(4, "big")


def _hmac512(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha512).digest()


@dataclass
class BIP32Node:
    k: int
    c: bytes
    depth: int = 0
    parent_fp: bytes = b"\x00\x00\x00\x00"
    child_number: int = 0

    def __post_init__(self) -> None:
        self._pub_compressed: bytes | None = None

    def pubkey(self, compressed: bool = True) -> bytes:
        if compressed:
            if self._pub_compressed is None:
                self._pub_compressed = secp().pubkey(self.k, compressed=True)
            return self._pub_compressed
        return secp().pubkey(self.k, compressed=False)

    def fingerprint(self) -> bytes:
        return hash160(self.pubkey(True))[:4]

    def child_secret(self, index: int) -> int:
        """CKDpriv, returning only the child private scalar (fast path)."""
        if index & HARDENED:
            data = b"\x00" + self.k.to_bytes(32, "big") + ser32(index)
        else:
            data = self.pubkey(True) + ser32(index)
        I = _hmac512(self.c, data)
        il = int.from_bytes(I[:32], "big")
        if il >= SECP256K1_N:
            raise ValueError("invalid BIP32 child (IL >= n)")
        k_child = (il + self.k) % SECP256K1_N
        if k_child == 0:
            raise ValueError("invalid BIP32 child (zero key)")
        return k_child

    def child(self, index: int) -> "BIP32Node":
        """CKDpriv. index >= 2^31 means hardened."""
        k_child = self.child_secret(index)
        if index & HARDENED:
            data = b"\x00" + self.k.to_bytes(32, "big") + ser32(index)
        else:
            data = self.pubkey(True) + ser32(index)
        I = _hmac512(self.c, data)
        return BIP32Node(
            k=k_child,
            c=I[32:],
            depth=self.depth + 1,
            parent_fp=self.fingerprint(),
            child_number=index,
        )

    def xprv(self) -> str:
        payload = (
            XPRV_VERSION
            + bytes([self.depth])
            + self.parent_fp
            + ser32(self.child_number)
            + self.c
            + b"\x00"
            + self.k.to_bytes(32, "big")
        )
        return b58encode_check(payload)

    def xpub(self) -> str:
        payload = (
            XPUB_VERSION
            + bytes([self.depth])
            + self.parent_fp
            + ser32(self.child_number)
            + self.c
            + self.pubkey(True)
        )
        return b58encode_check(payload)


def master_from_seed(seed: bytes) -> BIP32Node:
    I = _hmac512(b"Bitcoin seed", seed)
    k = int.from_bytes(I[:32], "big")
    if not 1 <= k < SECP256K1_N:
        raise ValueError("invalid master key")
    return BIP32Node(k=k, c=I[32:])


def parse_path(path: str) -> list[int]:
    """Parse m/0'/1/2h/2/1000000000 into hardened-aware indices."""
    parts = path.strip().split("/")
    if not parts or parts[0] != "m":
        raise ValueError(f"path must start with m: {path!r}")
    out: list[int] = []
    for part in parts[1:]:
        if part == "":
            continue
        hardened = part.endswith("'") or part.endswith("h") or part.endswith("H")
        if hardened:
            part = part[:-1]
        idx = int(part)
        if not 0 <= idx < HARDENED:
            raise ValueError("path index out of range")
        out.append(idx | (HARDENED if hardened else 0))
    return out


def derive_path(seed: bytes, path: str) -> BIP32Node:
    node = master_from_seed(seed)
    for idx in parse_path(path):
        node = node.child(idx)
    return node


# BIP-0032 test vector 1 (https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
VECTOR1_SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
VECTOR1 = [
    (
        "m",
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
    ),
    (
        "m/0'",
        "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
        "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
    ),
    (
        "m/0'/1",
        "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
        "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
    ),
    (
        "m/0'/1/2'",
        "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
        "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
    ),
    (
        "m/0'/1/2'/2",
        "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
        "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
    ),
    (
        "m/0'/1/2'/2/1000000000",
        "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
        "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
    ),
]


def selftest() -> None:
    for path, want_xprv, want_xpub in VECTOR1:
        node = derive_path(VECTOR1_SEED, path)
        assert node.xprv() == want_xprv, f"xprv mismatch at {path}"
        assert node.xpub() == want_xpub, f"xpub mismatch at {path}"
    # Master private key / chain code from the spec's vector.
    m = master_from_seed(VECTOR1_SEED)
    assert m.k == int(
        "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35", 16
    )
    assert m.c.hex() == "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"
    print("BIP32 test vector 1: PASS")


if __name__ == "__main__":
    selftest()
