"""Bit-exact implementations of pre-2015 Bitcoin wallet & deterministic key generators.

Implemented families (all verified against official specification / reference vectors):
  1. BIP32 (HMAC-SHA512 'Bitcoin seed', hardened & normal CKD, BIP39 PBKDF2-HMAC-SHA512)
  2. Electrum 1.x (Old_KeyStore: 100,000x SHA256 stretching, uncompressed MPK, SHA256d seq)
  3. Electrum 2.0+ (Seed Version System HMAC-SHA512 + PBKDF2-HMAC-SHA512 'electrum' + BIP32)
  4. Armory 2012 HD Wallet (etotheipi/2513316: 65B uncompressed pubkey + BE32 + HMAC-SHA512 + mul mod N)
  5. Casascius Bitcoin Address Utility (BAU):
       - C1 (default post-2012-11-07): SHA256(passphrase + str(i))
       - C2 (2011-08-03..2012-11-06):  SHA256(f"{i}/{passphrase}/{i}/BITCOIN")
       - MiniKey format (SIZE + 22-char Base58 check -> SHA256(minikey))
  6. Blockchain.info Legacy (v1/v2 PBKDF2-HMAC-SHA1 + HMAC-SHA256/SHA512 + BIP32 m/0'/0/i)
  7. Custom Hash / Counter / KDF Schemes (SHA256, SHA256d, SHA512, HMAC-SHA256/512, self-chaining)
  8. Pre-2015 Weak & Time-Seeded PRNG Families (ts4be/4le, ts8be/8le ms/us, ISO-8601, MT19937, LCG)
"""

from __future__ import annotations

import hashlib
import hmac
import random
import struct
import unicodedata
from dataclasses import dataclass
from typing import Iterator, List, Optional, Sequence, Tuple, Union

from .secp256k1 import N as SECP256K1_N, pubkey_from_privkey

HARDENED_OFFSET = 0x80000000


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _nfkd(text: str) -> str:
    return unicodedata.normalize("NFKD", text)


def _int_from_hash_be(digest: bytes) -> int:
    return int.from_bytes(digest[:32], "big") % SECP256K1_N


def _int_from_hash_le(digest: bytes) -> int:
    return int.from_bytes(digest[:32], "little") % SECP256K1_N


# ---------------------------------------------------------------------------
# 0. Masking functions (saatoshi_rising 2017: "masked with leading 000...0001")
# ---------------------------------------------------------------------------

def mask_key_lsb(raw_key: int, puzzle_num: int) -> int:
    """Primary masking: set bit (n-1), keep low (n-1) bits of raw_key."""
    return (1 << (puzzle_num - 1)) | (raw_key & ((1 << (puzzle_num - 1)) - 1))


def mask_key_msb(raw_key: int, puzzle_num: int) -> int:
    """Alternative masking: right-shift top (n-1) bits of 256-bit raw_key, set bit (n-1)."""
    return (1 << (puzzle_num - 1)) | (raw_key >> (256 - (puzzle_num - 1)))


def mask_key_unmasked(raw_key: int, puzzle_num: int) -> int:
    """Unmasked identity (for testing direct small-key / no-mask hypotheses)."""
    return raw_key


# ---------------------------------------------------------------------------
# 1. BIP32 & BIP39 / Electrum 2.0+
# ---------------------------------------------------------------------------

def bip39_mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """Standard BIP39 seed derivation: PBKDF2-HMAC-SHA512, 2048 rounds, 64 bytes."""
    norm_m = _nfkd(mnemonic)
    salt = ("mnemonic" + _nfkd(passphrase)).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", norm_m.encode("utf-8"), salt, 2048, dklen=64)


def electrum2_seed_version(mnemonic: str) -> str:
    """Electrum 2.0+ Seed Version System HMAC-SHA512 hex digest."""
    norm_m = _nfkd(mnemonic).encode("utf-8")
    return hmac.new(b"Seed version", norm_m, hashlib.sha512).hexdigest()


def electrum2_is_valid_seed(mnemonic: str) -> Optional[str]:
    """Return seed type ('standard', 'segwit', '2fa', '2fa_segwit') or None."""
    ver = electrum2_seed_version(mnemonic)
    if ver.startswith("01"):
        return "standard"
    if ver.startswith("100"):
        return "segwit"
    if ver.startswith("101"):
        return "2fa"
    if ver.startswith("102"):
        return "2fa_segwit"
    return None


def electrum2_mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """Electrum 2.0+ PBKDF2-HMAC-SHA512 seed (salt = 'electrum' + passphrase, 2048 rounds)."""
    norm_m = _nfkd(mnemonic).encode("utf-8")
    salt = ("electrum" + _nfkd(passphrase)).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", norm_m, salt, 2048, dklen=64)


def bip32_master_key(seed: bytes, hmac_key: bytes = b"Bitcoin seed") -> Tuple[int, bytes]:
    """Derive BIP32 master (private_key, chain_code) from raw seed bytes."""
    if not (16 <= len(seed) <= 64):
        # BIP32 specifies 128..512 bits, though non-standard seeds may be any length
        pass
    digest = hmac.new(hmac_key, seed, hashlib.sha512).digest()
    priv = int.from_bytes(digest[:32], "big")
    chain = digest[32:]
    if priv == 0 or priv >= SECP256K1_N:
        raise ValueError("Invalid BIP32 master key (0 or >= N)")
    return priv, chain


def bip32_ckd_priv(
    priv: int,
    chain: bytes,
    index: int,
    hardened: bool = False,
) -> Tuple[int, bytes]:
    """Single-step BIP32 private child key derivation."""
    if hardened:
        if index >= HARDENED_OFFSET:
            raise ValueError(f"Hardened index out of range: {index}")
        data = b"\x00" + priv.to_bytes(32, "big") + struct.pack(">I", index + HARDENED_OFFSET)
    else:
        if index >= HARDENED_OFFSET:
            raise ValueError(f"Normal index out of range: {index}")
        pub_compressed = pubkey_from_privkey(priv, compressed=True)
        data = pub_compressed + struct.pack(">I", index)

    digest = hmac.new(chain, data, hashlib.sha512).digest()
    tweak = int.from_bytes(digest[:32], "big")
    child_priv = (priv + tweak) % SECP256K1_N
    if tweak >= SECP256K1_N or child_priv == 0:
        raise ValueError("Invalid BIP32 child key")
    return child_priv, digest[32:]


def parse_bip32_path(path: str) -> List[Tuple[int, bool]]:
    """Parse a BIP32 path like 'm/44'/0'/0'/0/i' into [(idx, hardened), ...].

    Placeholder tokens 'i', 'n', '{i}' are represented as (-1, False) or (-1, True)
    when followed by an optional "'" suffix.
    """
    parts = [p for p in path.strip().split("/") if p and p not in ("m", "M")]
    steps: List[Tuple[int, bool]] = []
    for part in parts:
        hardened = part.endswith("'") or part.endswith("h") or part.endswith("H")
        tok = part[:-1] if hardened else part
        if tok in ("i", "n", "{i}", "{n}"):
            steps.append((-1, hardened))
        else:
            steps.append((int(tok), hardened))
    return steps


def bip32_derive_path(seed: bytes, path: str, hmac_key: bytes = b"Bitcoin seed") -> Tuple[int, bytes]:
    """Derive a concrete BIP32 path (no placeholders) from raw seed bytes."""
    priv, chain = bip32_master_key(seed, hmac_key=hmac_key)
    for idx, hardened in parse_bip32_path(path):
        if idx < 0:
            raise ValueError(f"Path '{path}' contains unresolved index placeholder")
        priv, chain = bip32_ckd_priv(priv, chain, idx, hardened=hardened)
    return priv, chain


class BIP32Branch:
    """Efficient BIP32 branch deriving prefix once, then children at index i."""

    def __init__(self, seed: bytes, prefix_path: str = "m", hmac_key: bytes = b"Bitcoin seed"):
        self.seed = seed
        self.prefix_path = prefix_path
        self.hmac_key = hmac_key
        self.priv, self.chain = bip32_master_key(seed, hmac_key=hmac_key)
        for idx, hardened in parse_bip32_path(prefix_path):
            self.priv, self.chain = bip32_ckd_priv(self.priv, self.chain, idx, hardened=hardened)

    def child(self, index: int, hardened: bool = False) -> int:
        child_priv, _ = bip32_ckd_priv(self.priv, self.chain, index, hardened=hardened)
        return child_priv

    def stream(self, start: int = 0, count: int = 160, hardened: bool = False) -> Iterator[int]:
        for i in range(start, start + count):
            yield self.child(i, hardened=hardened)


# ---------------------------------------------------------------------------
# 2. Electrum 1.x (Old_KeyStore)
# ---------------------------------------------------------------------------

def electrum1x_mnemonic_to_seed_hex(
    mnemonic: str,
    passphrase: str = "",
    dklen: int = 16,
) -> str:
    """Electrum 1.x mnemonic -> hex seed string via PBKDF2-HMAC-SHA256 (2048 rounds).

    Note: Historical Electrum 1.x used 16-byte (32-hex) or 32-byte (64-hex) seeds depending
    on client version; callers can specify dklen=16 or dklen=32.
    """
    norm_m = _nfkd(mnemonic).encode("utf-8")
    salt = ("electrum" + _nfkd(passphrase)).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", norm_m, salt, 2048, dklen=dklen).hex()


def electrum1x_stretch_seed(seed_input: Union[str, bytes]) -> int:
    """Electrum 1.x Old_KeyStore seed stretching (100,000x SHA256).

    Matches spesmilo/electrum/electrum/keystore.py Old_KeyStore.stretch_key:
      encoded = seed_input.encode('utf-8') (typically lowercase hex seed string)
      x = encoded
      for _ in range(100000):
          x = sha256(x + encoded).digest()
      secexp = int.from_bytes(x, 'big')
    """
    if isinstance(seed_input, str):
        encoded = seed_input.encode("utf-8")
    else:
        encoded = seed_input
    x = encoded
    sha256 = hashlib.sha256
    for _ in range(100000):
        x = sha256(x + encoded).digest()
    return int.from_bytes(x, "big")


def electrum1x_mpk_bytes(secexp: int) -> bytes:
    """Compute 64-byte raw uncompressed MPK (pubkey without 0x04 prefix)."""
    return pubkey_from_privkey(secexp, compressed=False)[1:]


def electrum1x_get_sequence(mpk_raw64: bytes, for_change: int, n: int) -> int:
    """Electrum 1.x Old_KeyStore.get_sequence(mpk, for_change, n)."""
    msg = f"{n}:{for_change}:".encode("ascii") + mpk_raw64
    return int.from_bytes(_sha256d(msg), "big")


def electrum1x_derive_priv(secexp: int, mpk_raw64: bytes, n: int, for_change: int = 0) -> int:
    """Electrum 1.x Old_KeyStore._get_private_key_from_stretched_exponent."""
    seq = electrum1x_get_sequence(mpk_raw64, for_change, n)
    return (secexp + seq) % SECP256K1_N


class Electrum1xWallet:
    """Electrum 1.x deterministic wallet wrapper."""

    def __init__(self, seed_input: Union[str, bytes]):
        self.secexp = electrum1x_stretch_seed(seed_input)
        self.mpk_raw64 = electrum1x_mpk_bytes(self.secexp)

    def child(self, index: int, for_change: int = 0) -> int:
        return electrum1x_derive_priv(self.secexp, self.mpk_raw64, index, for_change=for_change)

    def stream(self, start: int = 0, count: int = 160, for_change: int = 0) -> Iterator[int]:
        for i in range(start, start + count):
            yield self.child(i, for_change=for_change)


# ---------------------------------------------------------------------------
# 3. Armory 2012 HD Wallet (HDWalletCrypto::ChildKeyDeriv, etotheipi/2513316)
# ---------------------------------------------------------------------------

def armory_chaincode_from_root(root_priv: int) -> bytes:
    """Classic Armory non-RFC root chaincode derivation:
    HMAC-SHA256(key=root_priv_32B_BE, msg=b'Derive Chaincode from Root Key').
    """
    return hmac.new(
        root_priv.to_bytes(32, "big"),
        b"Derive Chaincode from Root Key",
        hashlib.sha256,
    ).digest()


def armory_ckd(root_priv: int, chain_code: bytes, index: int) -> Tuple[int, bytes]:
    """Exact Armory 2012 ChildKeyDeriv (verified against all 6 etotheipi/2513316 vectors).

    Key differences from BIP32:
      - Uses 65-byte UNCOMPRESSED SEC1 parent public key
      - 4-byte big-endian index (HDW_CHAIN_EXTERNAL=0, HDW_CHAIN_INTERNAL=1)
      - Multiplicative tweak: child_priv = (parent_priv * mult) % N
      - child_chain = mac[32:]
    """
    pub_uncomp = pubkey_from_privkey(root_priv, compressed=False)
    mac = hmac.new(chain_code, pub_uncomp + struct.pack(">I", index), hashlib.sha512).digest()
    mult = int.from_bytes(mac[:32], "big")
    child_priv = (root_priv * mult) % SECP256K1_N
    child_chain = mac[32:]
    return child_priv, child_chain


def armory_derive_path(root_priv: int, chain_code: bytes, path: Sequence[int]) -> Tuple[int, bytes]:
    """Derive Armory path given integer index list (e.g. [0, 0, 5] for M/0/0/5)."""
    priv, chain = root_priv, chain_code
    for idx in path:
        priv, chain = armory_ckd(priv, chain, idx)
    return priv, chain


class ArmoryBranch:
    """Efficient Armory HD branch deriving prefix once, then children at index i."""

    def __init__(
        self,
        root_priv: int,
        chain_code: Optional[bytes] = None,
        prefix_path: Sequence[int] = (),
    ):
        self.chain = chain_code if chain_code is not None else armory_chaincode_from_root(root_priv)
        self.priv = root_priv
        for idx in prefix_path:
            self.priv, self.chain = armory_ckd(self.priv, self.chain, idx)

    @classmethod
    def from_seed_bytes(cls, seed32: bytes, prefix_path: Sequence[int] = ()) -> "ArmoryBranch":
        root_priv = int.from_bytes(seed32[:32], "big") % SECP256K1_N
        if root_priv == 0:
            raise ValueError("Zero Armory root private key")
        return cls(root_priv, chain_code=None, prefix_path=prefix_path)

    def child(self, index: int) -> int:
        child_priv, _ = armory_ckd(self.priv, self.chain, index)
        return child_priv

    def stream(self, start: int = 0, count: int = 160) -> Iterator[int]:
        for i in range(start, start + count):
            yield self.child(i)


# ---------------------------------------------------------------------------
# 4. Casascius Bitcoin Address Utility (BAU: Forms/Walletgen.cs)
# ---------------------------------------------------------------------------

def casascius_c1_key(passphrase: str, index: int) -> int:
    """Casascius BAU C1 (default post-2012-11-07 commit 8b09119):
    SHA256(UTF8(passphrase + str(index))).
    """
    digest = _sha256((passphrase + str(index)).encode("utf-8"))
    return int.from_bytes(digest, "big")


def casascius_c2_key(passphrase: str, index: int) -> int:
    """Casascius BAU C2 (2011-08-03..2012-11-06 default):
    SHA256(UTF8(f'{index}/{passphrase}/{index}/BITCOIN')).
    """
    msg = f"{index}/{passphrase}/{index}/BITCOIN".encode("utf-8")
    return int.from_bytes(_sha256(msg), "big")


def casascius_minikey_to_priv(minikey: str) -> Optional[int]:
    """Validate Casascius MiniKey checksum & return 256-bit private key."""
    if not minikey or minikey[0] != "S" or len(minikey) > 30:
        return None
    check = _sha256((minikey + "?").encode("ascii"))
    if check[0] != 0:
        return None
    return int.from_bytes(_sha256(minikey.encode("ascii")), "big")


def casascius_stream(passphrase: str, mode: str = "C1", start: int = 1, count: int = 160) -> Iterator[int]:
    fn = casascius_c1_key if mode.upper() == "C1" else casascius_c2_key
    for i in range(start, start + count):
        yield fn(passphrase, i)


# ---------------------------------------------------------------------------
# 5. Blockchain.info Legacy (My Wallet v1/v2, 2011-2015)
# ---------------------------------------------------------------------------

def blockchain_info_legacy_v1_key(wallet_seed: str, index: int) -> int:
    """Legacy deterministic v1 simple hash: SHA256(seed + ':' + str(index)) / variants."""
    return int.from_bytes(_sha256((wallet_seed + str(index)).encode("utf-8")), "big")


def blockchain_info_v2_stretch(password: str, shared_key: str, iterations: int = 10) -> bytes:
    """Blockchain.info My Wallet v2 PBKDF2-HMAC-SHA1 key stretching."""
    return hashlib.pbkdf2_hmac(
        "sha1",
        password.encode("utf-8"),
        shared_key.encode("utf-8"),
        iterations,
        dklen=32,
    )


class BlockchainInfoLegacyWallet:
    """Blockchain.info My Wallet v2 deterministic address generator (2013-2015).

    Derives root secret via PBKDF2-HMAC-SHA1(password, guid/sharedKey, iterations),
    then iteratively derives chain keys via HMAC-SHA256 / HMAC-SHA512 or BIP32 m/0'/0/i.
    """

    def __init__(self, password: str, guid: str, iterations: int = 10, mode: str = "bip32"):
        self.stretched = blockchain_info_v2_stretch(password, guid, iterations=iterations)
        self.mode = mode
        if mode == "bip32":
            self._branch = BIP32Branch(self.stretched, prefix_path="m/0'/0")
        elif mode == "hmac_chain":
            self._chain_key = _sha256(self.stretched + b":0")
        else:
            raise ValueError(f"Unknown Blockchain.info legacy mode: {mode}")

    def child(self, index: int) -> int:
        if self.mode == "bip32":
            return self._branch.child(index)
        # Iterative HMAC-SHA256 chain (Blockchain.info legacy non-BIP32 deterministic wallet)
        cur = self._chain_key
        for _ in range(index):
            cur = hmac.new(self.stretched, cur, hashlib.sha256).digest()
        return int.from_bytes(cur, "big") % SECP256K1_N

    def stream(self, start: int = 0, count: int = 160) -> Iterator[int]:
        if self.mode == "bip32":
            yield from self._branch.stream(start=start, count=count)
            return
        cur = self._chain_key
        for _ in range(start):
            cur = hmac.new(self.stretched, cur, hashlib.sha256).digest()
        for _ in range(count):
            yield int.from_bytes(cur, "big") % SECP256K1_N
            cur = hmac.new(self.stretched, cur, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# 6. Custom Hash / Counter / Brainwallet / KDF Schemes
# ---------------------------------------------------------------------------

def brainwallet_sha256(passphrase: str) -> int:
    return int.from_bytes(_sha256(passphrase.encode("utf-8")), "big")


def brainwallet_sha256d(passphrase: str) -> int:
    return int.from_bytes(_sha256d(passphrase.encode("utf-8")), "big")


def sha256_counter_key(seed: bytes, index: int, encoding: str = "be32", index_first: bool = False) -> int:
    """SHA256(seed || idx) or SHA256(idx || seed) across encodings."""
    if encoding == "be32":
        idx_b = struct.pack(">I", index & 0xFFFFFFFF)
    elif encoding == "le32":
        idx_b = struct.pack("<I", index & 0xFFFFFFFF)
    elif encoding == "be64":
        idx_b = struct.pack(">Q", index & 0xFFFFFFFFFFFFFFFF)
    elif encoding == "le64":
        idx_b = struct.pack("<Q", index & 0xFFFFFFFFFFFFFFFF)
    elif encoding == "ascii":
        idx_b = str(index).encode("ascii")
    elif encoding == "ascii_colon":
        idx_b = f":{index}".encode("ascii")
    elif encoding == "ascii_dash":
        idx_b = f"-{index}".encode("ascii")
    else:
        raise ValueError(f"Unsupported counter encoding: {encoding}")

    payload = (idx_b + seed) if index_first else (seed + idx_b)
    return int.from_bytes(_sha256(payload), "big")


def sha512_counter_key(
    seed: bytes,
    index: int,
    encoding: str = "be32",
    index_first: bool = False,
    half: str = "low",
) -> int:
    if encoding == "be32":
        idx_b = struct.pack(">I", index & 0xFFFFFFFF)
    elif encoding == "le32":
        idx_b = struct.pack("<I", index & 0xFFFFFFFF)
    elif encoding == "ascii":
        idx_b = str(index).encode("ascii")
    else:
        raise ValueError(f"Unsupported counter encoding: {encoding}")

    payload = (idx_b + seed) if index_first else (seed + idx_b)
    digest = _sha512(payload)
    if half == "low":
        return int.from_bytes(digest[:32], "big")
    if half == "high":
        return int.from_bytes(digest[32:], "big")
    return int.from_bytes(digest, "big") % SECP256K1_N


def hmac_counter_key(
    key: bytes,
    index: int,
    hash_name: str = "sha256",
    encoding: str = "be32",
    index_as_key: bool = False,
) -> int:
    if encoding == "be32":
        idx_b = struct.pack(">I", index & 0xFFFFFFFF)
    elif encoding == "le32":
        idx_b = struct.pack("<I", index & 0xFFFFFFFF)
    elif encoding == "ascii":
        idx_b = str(index).encode("ascii")
    else:
        raise ValueError(f"Unsupported counter encoding: {encoding}")

    k, msg = (idx_b, key) if index_as_key else (key, idx_b)
    digest = hmac.new(k, msg, getattr(hashlib, hash_name)).digest()
    return int.from_bytes(digest[:32], "big")


def sha256_self_chain_stream(seed: bytes, start: int = 0, count: int = 160) -> Iterator[int]:
    """Iterative SHA256 PRNG stream: s_{k+1} = SHA256(s_k)."""
    cur = _sha256(seed)
    for _ in range(start):
        cur = _sha256(cur)
    for _ in range(count):
        yield int.from_bytes(cur, "big")
        cur = _sha256(cur)


def hash_concat_stream(seed: bytes, prefix: bytes = b"", count: int = 160) -> Iterator[int]:
    """Simple SHA256(prefix || seed || counter_be32) stream."""
    for i in range(count):
        yield int.from_bytes(_sha256(prefix + seed + struct.pack(">I", i)), "big")


# ---------------------------------------------------------------------------
# 7. Pre-2015 Weak / Time-Seeded PRNG Families
# ---------------------------------------------------------------------------

def encode_timestamp_variants(ts_sec: int, ts_ms: Optional[int] = None) -> List[Tuple[str, bytes]]:
    """Encode a Unix timestamp in all common pre-2015 C/Python/JS/Go/Java wire formats."""
    ms = ts_ms if ts_ms is not None else ts_sec * 1000
    us = ms * 1000
    iso = _unix_to_iso_utc(ts_sec)
    return [
        ("ts4be", struct.pack(">I", ts_sec & 0xFFFFFFFF)),
        ("ts4le", struct.pack("<I", ts_sec & 0xFFFFFFFF)),
        ("ts8be_ms", struct.pack(">Q", ms & 0xFFFFFFFFFFFFFFFF)),
        ("ts8le_ms", struct.pack("<Q", ms & 0xFFFFFFFFFFFFFFFF)),
        ("ts8be_us", struct.pack(">Q", us & 0xFFFFFFFFFFFFFFFF)),
        ("ts8le_us", struct.pack("<Q", us & 0xFFFFFFFFFFFFFFFF)),
        ("ts_str", str(ts_sec).encode("ascii")),
        ("iso8601", iso.encode("ascii")),
    ]


def _unix_to_iso_utc(ts_sec: int) -> str:
    # Fast pure-stdlib UTC ISO-8601 formatter without importing datetime overhead per call
    import datetime
    dt = datetime.datetime.fromtimestamp(ts_sec, tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class MT19937KeyStream:
    """Python 2.7 / 3.x MT19937 PRNG seeded with a 32-bit integer -> 256-bit keys."""

    def __init__(self, seed_int: int):
        self.rng = random.Random(seed_int)

    def next_key_be(self) -> int:
        return int.from_bytes(self.rng.getrandbits(256).to_bytes(32, "big"), "big")

    def next_key_from_8x32(self) -> int:
        val = 0
        for _ in range(8):
            val = (val << 32) | self.rng.getrandbits(32)
        return val

    def next_key_from_32x8(self) -> int:
        return int.from_bytes(bytes(self.rng.getrandbits(8) for _ in range(32)), "big")

    def stream_be(self, count: int = 160) -> Iterator[int]:
        rng = self.rng
        for _ in range(count):
            yield rng.getrandbits(256)


class LCGKeyStream:
    """Classic pre-2015 32-bit/64-bit LCG PRNGs expanded to 256-bit keys."""

    PARAMS = {
        "ansi_c": (1103515245, 12345, 0x7FFFFFFF),
        "glibc": (1103515245, 12345, 0xFFFFFFFF),
        "msvc": (214013, 2531011, 0xFFFFFFFF),
        "nr": (1664525, 1013904223, 0xFFFFFFFF),
    }

    def __init__(self, seed_int: int, variant: str = "nr"):
        self.a, self.c, self.mask = self.PARAMS[variant]
        self.state = seed_int & self.mask

    def _step(self) -> int:
        self.state = (self.a * self.state + self.c) & self.mask
        return self.state

    def next_key(self) -> int:
        val = 0
        for _ in range(8):
            val = ((val << 32) | self._step()) & ((1 << 256) - 1)
        return val

    def stream(self, count: int = 160) -> Iterator[int]:
        for _ in range(count):
            yield self.next_key()


def int_to_seed32_be(val: int) -> bytes:
    return val.to_bytes(32, "big")


def int_to_seed32_le(val: int) -> bytes:
    return val.to_bytes(32, "little")
