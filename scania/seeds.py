"""Curated low-entropy seed candidates for deterministic-wallet hypotheses.

These are guesses a researcher can justify from public primary-source context
(creator handle, dates, puzzle TXID/addresses, creator's own words).  This is a
small targeted list, not a password cracker.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Seed:
    label: str
    data: bytes
    curated: bool = True


BASE_TEXTS = [
    "",
    "0", "1", "2", "42", "123", "1234", "12345", "123456", "12345678", "123456789",
    "password", "Password", "passphrase", "secret", "changeme", "letmein", "qwerty",
    "bitcoin", "Bitcoin", "BITCOIN", "bitcoin2015", "bitcoin 2015",
    "bitcoinpuzzle", "bitcoin-puzzle", "bitcoin_puzzle", "bitcoin puzzle",
    "Bitcoin Puzzle", "BitcoinPuzzle", "bitcoinpuzzletransaction",
    "puzzle", "Puzzle", "puzzle71", "puzzle 71", "puzzle-71", "puzzle_71",
    "saatoshi", "saatoshi_rising", "saatoshi rising", "Saatoshi_Rising",
    "Satoshi", "satoshi", "Satoshi Nakamoto", "satoshi nakamoto",
    "satoshinakamoto", "SatoshiNakamoto",
    "2015", "20150115", "15012015", "2015-01-15", "2015/01/15", "15-01-2015",
    "January 15 2015", "15 January 2015", "2015-01-15T18:07:14Z",
    "2015-01-15 18:07:14",
    "There is no pattern", "there is no pattern", "There is no pattern.",
    "There is no pattern. It is just consecutive keys from a deterministic wallet",
    "consecutive keys from a deterministic wallet",
    "deterministic wallet", "masked with leading 000...0001", "000...0001",
    "It is simply a crude measuring instrument", "crude measuring instrument",
    "cracking strength of the community",
    "Bitcoin puzzle transaction", "bitcoin puzzle transaction", "1306983",
    "08389f34c98c606322740c0be6a7125d9860bb8d5cb182c02f98461e5fa6cd15",
    "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
    "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU",
    "19ZewH8Kk1PDbSNdJ97FP4EiCjTRaZMZQA",
    "genesis", "Genesis", "Hal Finney", "hal finney", "Mike Caldwell", "mike caldwell",
    "Casascius", "casascius",
    "correct horse battery staple", "Correct Horse Battery Staple",
    "bitcoin is awesome", "Bitcoin is awesome", "to the moon", "HODL",
    "Let there be Bitcoin", "let there be bitcoin",
    "In Bitcoin We Trust", "in bitcoin we trust",
    "BTC", "btc", "crypto", "Crypto", "blockchain", "Blockchain",
    "saatoshi_rising2015", "saatoshi_rising2015-01-15",
    "saatoshi_rising15012015",
]

HEX_CHARS = set("0123456789abcdefABCDEF")


def _is_hex(s: str) -> bool:
    return len(s) >= 8 and len(s) % 2 == 0 and all(c in HEX_CHARS for c in s)


def curated_seeds() -> list[Seed]:
    out: list[Seed] = []
    seen: set[tuple[str, bytes]] = set()

    def add(label: str, data: bytes) -> None:
        key = (label, data)
        if key not in seen:
            seen.add(key)
            out.append(Seed(label=label, data=data))

    for s in BASE_TEXTS:
        add(f"utf8:{s!r}", s.encode("utf-8"))
        if _is_hex(s):
            add(f"hex:{s!r}", bytes.fromhex(s))
        if s.isdigit():
            v = int(s)
            nbytes = max(1, (v.bit_length() + 7) // 8)
            add(f"intbe:{s}", v.to_bytes(nbytes, "big"))
            add(f"u32be:{s}", v.to_bytes(4, "big") if v < 2**32 else v.to_bytes(8, "big"))
            add(f"u64be:{s}", v.to_bytes(8, "big") if v < 2**64 else v.to_bytes(16, "big"))
    return out


def small_int_seeds(count: int) -> list[Seed]:
    out: list[Seed] = []
    for i in range(count):
        out.append(Seed(f"int-ascii:{i}", str(i).encode("ascii"), curated=False))
        out.append(Seed(f"int-u32be:{i}", i.to_bytes(4, "big"), curated=False))
    return out


if __name__ == "__main__":
    cs = curated_seeds()
    print(f"curated seeds: {len(cs)}")
    for s in cs[:10]:
        print(" ", s.label)
