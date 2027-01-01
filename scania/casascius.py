"""Casascius Bitcoin Address Utility (BAU) bulk deterministic generations.

Formulas from Walletgen.cs (see lutfiEmre/bitcoin-puzzle-71-research dossier):
  C1 (GenerationFormula == 1, HEAD default):  SHA256(passphrase || decimal(i))
  C2 (GenerationFormula == 0, 2011 default):  SHA256(decimal(i) || "/" || passphrase
                                                     || "/" || decimal(i) || "/BITCOIN")
Index i is 1-based; passphrase is UTF-8 bytes as typed.
"""

from __future__ import annotations

import hashlib

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

PUBLISHED_PASSPHRASE = (
    b"Sample passphrase that should not be used for any real Bitcoin money transactions."
)
PUBLISHED_WIF_1 = "5JwH8jmznh4RbyMBYXMwzPL45pnr8FW9TtwunSKfTz1ibyao8Ym"
PUBLISHED_PRIV_HEX_1 = "9392ac4225ccee1814c5e0958778dd5d2eeaf44cd2936bf15d632e7dbbf0a3f7"


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def c1(passphrase: bytes, i: int) -> bytes:
    if i < 1:
        raise ValueError("Casascius BAU indexing starts at 1")
    return sha256(passphrase + str(i).encode("ascii"))


def c2(passphrase: bytes, i: int) -> bytes:
    if i < 1:
        raise ValueError("Casascius BAU indexing starts at 1")
    d = str(i).encode("ascii")
    return sha256(d + b"/" + passphrase + b"/" + d + b"/BITCOIN")


def b58encode_check(payload: bytes) -> str:
    data = payload + sha256(sha256(payload))[:4]
    n = int.from_bytes(data, "big")
    chars: list[str] = []
    while n:
        n, rem = divmod(n, 58)
        chars.append(ALPHABET[rem])
    leading = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading + "".join(reversed(chars))


def wif_uncompressed(priv32: bytes) -> str:
    return b58encode_check(b"\x80" + priv32)


def selftest() -> None:
    assert c2(PUBLISHED_PASSPHRASE, 1).hex() == PUBLISHED_PRIV_HEX_1
    assert wif_uncompressed(c2(PUBLISHED_PASSPHRASE, 1)) == PUBLISHED_WIF_1
    assert wif_uncompressed(c1(PUBLISHED_PASSPHRASE, 1)) != PUBLISHED_WIF_1
    # trailing period is required for the published vector
    assert c2(PUBLISHED_PASSPHRASE[:-1], 1).hex() != PUBLISHED_PRIV_HEX_1
    print("Casascius BAU C2 published 2011 test vector: PASS")


if __name__ == "__main__":
    selftest()
