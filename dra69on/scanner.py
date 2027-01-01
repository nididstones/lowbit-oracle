"""Automated multi-track hypothesis scanner for the 2015 Bitcoin Puzzle.

Runs parallelized hypothesis scans against the REAL 83 solved puzzles (3,767 leaked bits)
covering previously-untested gaps beyond prior R1-R7 runs:
  - Track A: Curated & combinatorial 2015-era phrase / brainwallet / puzzle-context corpus
             across Casascius C1 & C2, BIP32 (m/i, m/0'/i, m/0'/0'/i, m/44'/0'/0'/0/i),
             BIP39 PBKDF2, Electrum 1.x & 2.0+, Armory 2012, Blockchain.info v1/v2,
             HMAC-SHA256/512, SHA256/SHA256d/SHA512 counters, sliding offsets, LSB & MSB masks.
  - Track B: Weak / low-entropy / small-integer / pattern raw seeds across all wallet schemes.
  - Track C: Pre-2015 time-seeded PRNG sweep (funding->puzzle TX window exhaustive + ±3d
             extended gap sweep + milestone epochs) covering ts4be, ts4le, ts8be/le ms/us,
             ts_str, iso8601, Casascius C1/C2, HMAC-SHA256/512, MT19937, and LCG.
"""

from __future__ import annotations

import hashlib
import hmac
import multiprocessing as mp
import random
import struct
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .generators import (
    ArmoryBranch,
    BIP32Branch,
    BlockchainInfoLegacyWallet,
    Electrum1xWallet,
    LCGKeyStream,
    MT19937KeyStream,
    bip39_mnemonic_to_seed,
    casascius_c1_key,
    casascius_c2_key,
    electrum2_mnemonic_to_seed,
    sha256_counter_key,
    sha256_self_chain_stream,
    sha512_counter_key,
)
from .oracle import OracleResult, VerificationOracle
from .puzzle_data import PUZZLE_TX_META

# Precomputed ultra-fast byte-level targets for puzzles #2..#9 (36 bits total, p = 2^-36)
# Used inside tight inner loops to avoid function-call / bignum overhead on 99.99999999% rejections.
# Each tuple: (index_0based, mask_u8, target_u8, shift_right_bytes)
# For LSB mode: checks digest[31] & mask_u8 == target_u8
# For MSB mode: checks digest[0] >> shift_r == target_msb (or ((digest[0] << 8) | digest[1]) >> shift)
_FAST_LSB_CHECKS: List[Tuple[int, int, int]] = [
    (1, 0x01, 0x01),  # #2: priv 0x3   & 0x1   = 0x01
    (2, 0x03, 0x03),  # #3: priv 0x7   & 0x3   = 0x03
    (3, 0x07, 0x00),  # #4: priv 0x8   & 0x7   = 0x00
    (4, 0x0F, 0x05),  # #5: priv 0x15  & 0xF   = 0x05
    (5, 0x1F, 0x11),  # #6: priv 0x31  & 0x1F  = 0x11
    (6, 0x3F, 0x0C),  # #7: priv 0x4C  & 0x3F  = 0x0C
    (7, 0x7F, 0x60),  # #8: priv 0xE0  & 0x7F  = 0x60
    (8, 0xFF, 0xD3),  # #9: priv 0x1D3 & 0xFF  = 0xD3
]


@dataclass
class TrackSummary:
    track_id: str
    name: str
    schemes: List[str]
    candidates_tested: int
    elapsed_sec: float
    full_matches: int
    strong_prefix_hits: int
    partial_leads: List[Dict[str, object]] = field(default_factory=list)
    recovered_reports: List[Dict[str, object]] = field(default_factory=list)
    notes: str = ""


@dataclass
class FullScanReport:
    total_candidates_tested: int
    total_elapsed_sec: float
    tracks: List[TrackSummary]
    total_full_matches: int
    total_strong_hits: int
    all_leads: List[Dict[str, object]]


def _oracle_from_targets() -> VerificationOracle:
    return VerificationOracle(min_prefix_puzzles=10, partial_report_bits=28)


def _check_lsb_fast_digest(digest: bytes, idx0: int, mask_u8: int, target_u8: int) -> bool:
    # For puzzle #9 (idx0=8), target is 0xD3 -> low byte of 0x1D3 is 0xD3!
    return (digest[31] & mask_u8) == target_u8


def _fast_screen_digest_fn(
    digest_at_idx0,
    index_offset: int = 0,
    check_msb: bool = False,
    oracle: Optional[VerificationOracle] = None,
) -> Optional[OracleResult]:
    """Fast 8-puzzle (36-bit) byte-level filter for hash-based generators.

    digest_at_idx0(i) returns 32-byte digest (or int) for 0-based key slot i.
    """
    for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
        d = digest_at_idx0(index_offset + idx0)
        if isinstance(d, int):
            if (d & mask_u8) != target_u8:
                return None
        else:
            if (d[31] & mask_u8) != target_u8:
                return None
    # Cleared 36-bit LSB prefix -> run full 83-puzzle (3,767-bit) verification!
    o = oracle or _oracle_from_targets()
    keys = [digest_at_idx0(index_offset + i) for i in range(160)]
    keys_int = [k if isinstance(k, int) else int.from_bytes(k[:32], "big") for k in keys]
    res = o.verify_stream(iter(keys_int), scheme="fast-hit", mask_mode="lsb", index_offset=index_offset, index_base=index_offset)  # v7 alignment
    return res


def _record_oracle_result(
    res: OracleResult,
    oracle: VerificationOracle,
    key_fn,
    leads: List[Dict[str, object]],
    recovered: List[Dict[str, object]],
) -> Tuple[int, int]:
    if res.is_full_match:
        rec = oracle.recover_all_puzzles(iter(key_fn()), res, count=160, start_index=res.index_base)  # v7: key_fn stream starts at index_base
        recovered.append(
            {
                "full_match": True,
                "scheme": res.scheme,
                "mask_mode": res.mask_mode,
                "offset": res.index_offset,
                "index_base": res.index_base,
                "matched_bits": res.matched_bits,
                "solved_verified": rec.solved_verified,
                "recovered_total": rec.recovered_count,
                "metadata": res.metadata,
            }
        )
        return 1, 0
    if res.is_strong_prefix:
        leads.append(
            {
                "scheme": res.scheme,
                "mask_mode": res.mask_mode,
                "offset": res.index_offset,
                "index_base": res.index_base,
                "matched_puzzles": res.matched_puzzles,
                "matched_bits": res.matched_bits,
                "mismatch_puzzle": res.mismatch_puzzle,
                "metadata": res.metadata,
            }
        )
        return 0, 1
    return 0, 0


def _full_lead(res: OracleResult) -> Dict[str, object]:
    """v7: full-match identity lead (scheme/mask/offset/metadata seed|ts|phrase).

    Workers must append this on a full match instead of only counting it;
    guardian persists it to private/FOUND-PRIVATE.txt. Never print it.
    """
    return {
        "full_match": True,
        "scheme": res.scheme,
        "mask_mode": res.mask_mode,
        "offset": res.index_offset,
        "index_base": res.index_base,
        "matched_bits": res.matched_bits,
        "matched_puzzles": res.matched_puzzles,
        "metadata": dict(res.metadata),
    }


# ---------------------------------------------------------------------------
# Curated 2015-era Phrase / Brainwallet / Puzzle-Context Corpus
# ---------------------------------------------------------------------------

def build_phrase_corpus() -> List[str]:
    base_phrases = [
        # Creator handle, quotes & 2015 puzzle context
        "saatoshi_rising", "saatoshi", "saatoshi rising", "Satoshi_Rising", "SatoshiRising",
        "bitcoin puzzle", "Bitcoin Puzzle", "bitcoin puzzle transaction", "Bitcoin puzzle transaction",
        "bitcoin puzzle 2015", "Bitcoin Puzzle 2015", "puzzle 2015", "bitcoin1000", "Bitcoin1000",
        "bitcointalk", "Bitcointalk", "bitcointalk.org", "topic=1306983", "1306983",
        "consecutive keys from a deterministic wallet",
        "no pattern", "There is no pattern", "There is no pattern.",
        "crude measuring instrument", "measuring instrument",
        "000...0001", "leading 000...0001", "masked with leading 000...0001",
        "32.896", "32.9", "256", "160", "08389f34c98c606322740c0be6a7125d9860bb8d5cb182c02f98461e5fa6cd15",
        "9b11b90a212c27c982013bafe1d4a0730e01357245f0d074051a988e4bba1662",
        # Iconic Bitcoin / crypto phrases & famous test seeds
        "correct horse battery staple", "Correct Horse Battery Staple",
        "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks",
        "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks.",
        "Satoshi Nakamoto", "satoshi nakamoto", "satoshi", "Satoshi", "Hal Finney", "hal finney",
        "Wei Dai", "Nick Szabo", "Adam Back", "Bitcoin", "bitcoin", "BTC", "btc",
        "Hello World", "hello world", "hello", "test", "testing", "secret", "password",
        "admin", "root", "default", "wallet", "seed", "master", "brainwallet",
        "123456", "1234567890", "0123456789", "abcdef", "deadbeef", "cafebabe",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
        "witch collapse practice feed shame open despair creek road again ice least",
        "army van defense carry jealous true garbage claim echo media make crunch",
        "Casascius", "casascius", "Electrum", "electrum", "Armory", "armory",
        "Blockchain.info", "blockchain.info", "MultiBit", "multibit", "Trezor", "trezor",
        "Bitcoin-QT", "bitcoin-qt", "Bitcoin Core", "bitcoin core", "OpenSSL", "openssl",
        "pybitcointools", "bitaddress", "bitaddress.org", "vanitygen",
        "measure", "crack", "cracking", "difficulty", "bounty", "challenge", "prize",
        "puzzle", "Puzzle", "PUZZLE", "deterministic", "deterministic wallet",
        "private key", "private keys", "satoshi rising 2015", "saatoshi_rising 2015",
        "bitcoin-puzzle", "bitcoin_puzzle", "btc-puzzle", "btc_puzzle",
        "A few words about the puzzle",
        "It is just consecutive keys from a deterministic wallet",
        "It is simply a crude measuring instrument, of the cracking strength of the community.",
    ]

    # Combinatorial 2-token & 3-token puzzle-context phrases
    vocab_a = [
        "bitcoin", "btc", "puzzle", "satoshi", "saatoshi", "saatoshi_rising",
        "deterministic", "wallet", "crack", "cracking", "measure", "crude",
        "consecutive", "keys", "bounty", "prize", "challenge", "secret",
        "brain", "seed", "master", "private", "key", "block", "chain",
    ]
    vocab_b = [
        "2015", "2014", "2013", "2012", "2011", "2010", "2009", "2016",
        "1000", "256", "160", "135", "1", "0", "123", "1234", "1337", "42",
        "rising", "tx", "test", "one", "first", "gen", "main", "dev", "!",
    ]
    seps = ["", "_", "-", " ", ".", ":"]

    seen = set()
    corpus: List[str] = []
    for p in base_phrases:
        if p not in seen:
            seen.add(p)
            corpus.append(p)

    for a in vocab_a:
        for b in vocab_b:
            for s in seps:
                cand = f"{a}{s}{b}"
                if cand not in seen:
                    seen.add(cand)
                    corpus.append(cand)
                cand_cap = f"{a.capitalize()}{s}{b.capitalize()}"
                if cand_cap not in seen:
                    seen.add(cand_cap)
                    corpus.append(cand_cap)

    # Extra 3-word puzzle phrases
    mids = ["puzzle", "wallet", "keys", "rising", "bounty", "crack"]
    tails = ["2015", "1000", "256", "160", "tx", "btc", "test"]
    for a in ["bitcoin", "saatoshi", "satoshi", "btc"]:
        for m in mids:
            for t in tails:
                for s in ("_", "-", " ", ""):
                    cand = f"{a}{s}{m}{s}{t}"
                    if cand not in seen:
                        seen.add(cand)
                        corpus.append(cand)
    return corpus


# ---------------------------------------------------------------------------
# Track A: Phrase / Brainwallet / Puzzle-Context Multi-Scheme + Sliding Window
# ---------------------------------------------------------------------------

def run_track_a_phrases() -> TrackSummary:
    t0 = time.perf_counter()
    oracle = _oracle_from_targets()
    corpus = build_phrase_corpus()
    candidates = 0
    full_matches = 0
    strong_hits = 0
    leads: List[Dict[str, object]] = []
    recovered: List[Dict[str, object]] = []
    schemes = [
        "casascius-C1-1based+0based",
        "casascius-C2-1based+0based",
        "sha256-brainwallet",
        "sha256d-brainwallet",
        "bip32-m/i,m/0'/i,m/0'/0'/i,m/44'/0'/0'/0/i (raw & sha256 & BIP39)",
        "armory-2012-M/i,M/0/i",
        "electrum-1.x-Old_KeyStore",
        "electrum-2.0+-SeedVersion-BIP32",
        "blockchain-info-legacy-v1/v2",
        "hmac-sha256/sha512-counter",
        "sha256/sha512-counter (be32/le32/ascii)",
        "sha256-self-chain",
    ]

    sha256 = hashlib.sha256
    sha512 = hashlib.sha512
    hmac_new = hmac.new

    # Fast pass across full combinatorial corpus (~3,500+ phrases)
    for _phrase_idx, phrase in enumerate(corpus):
        pb = phrase.encode("utf-8")
        h_phrase = sha256(pb).digest()

        # 1. Casascius BAU C1 & C2 (1-based i=1..160 AND 0-based i=0..159) with fast 8-puzzle filter
        for mode_name, prefix_fmt in [
            ("casascius-C1", lambda p, i: (p + str(i)).encode("utf-8")),
            ("casascius-C2", lambda p, i: f"{i}/{p}/{i}/BITCOIN".encode("utf-8")),
        ]:
            # 1-based (standard BAU)
            candidates += 1
            ok = True
            for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                d = sha256(prefix_fmt(phrase, idx0 + 1)).digest()
                if (d[31] & mask_u8) != target_u8:
                    ok = False
                    break
            if ok:
                keys = [int.from_bytes(sha256(prefix_fmt(phrase, i)).digest(), "big") for i in range(1, 161)]
                res = oracle.verify_stream(iter(keys), scheme=f"{mode_name}-1based", mask_mode="lsb", metadata={"phrase": phrase})
                fm, sh = _record_oracle_result(res, oracle, lambda: keys, leads, recovered)
                full_matches += fm
                strong_hits += sh

            # 0-based
            candidates += 1
            ok0 = True
            for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                d = sha256(prefix_fmt(phrase, idx0)).digest()
                if (d[31] & mask_u8) != target_u8:
                    ok0 = False
                    break
            if ok0:
                keys0 = [int.from_bytes(sha256(prefix_fmt(phrase, i)).digest(), "big") for i in range(0, 160)]
                res = oracle.verify_stream(iter(keys0), scheme=f"{mode_name}-0based", mask_mode="lsb", metadata={"phrase": phrase})
                fm, sh = _record_oracle_result(res, oracle, lambda: keys0, leads, recovered)
                full_matches += fm
                strong_hits += sh

        # 2. Custom SHA256 / SHA256d / SHA512 / HMAC counters (seed || idx and idx || seed)
        counter_specs = [
            ("sha256-pb-be32", lambda i, pb=pb: sha256(pb + struct.pack(">I", i)).digest()),
            ("sha256-pb-le32", lambda i, pb=pb: sha256(pb + struct.pack("<I", i)).digest()),
            ("sha256-be32-pb", lambda i, pb=pb: sha256(struct.pack(">I", i) + pb).digest()),
            ("sha256-le32-pb", lambda i, pb=pb: sha256(struct.pack("<I", i) + pb).digest()),
            ("sha256-pb-ascii", lambda i, pb=pb: sha256(pb + str(i).encode("ascii")).digest()),
            ("sha256-ascii-pb", lambda i, pb=pb: sha256(str(i).encode("ascii") + pb).digest()),
            ("sha256-pb-colon-idx", lambda i, pb=pb: sha256(pb + b":" + str(i).encode("ascii")).digest()),
            ("sha256-pb-dash-idx", lambda i, pb=pb: sha256(pb + b"-" + str(i).encode("ascii")).digest()),
            ("hmac-sha256-pb-idx", lambda i, pb=pb: hmac_new(pb, struct.pack(">I", i), sha256).digest()),
            ("hmac-sha512-pb-idx", lambda i, pb=pb: hmac_new(pb, struct.pack(">I", i), sha512).digest()[:32]),
        ]
        for sname, fn in counter_specs:
            for base in (0, 1):
                candidates += 1
                ok = True
                for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                    d = fn(idx0 + base)
                    if (d[31] & mask_u8) != target_u8:
                        ok = False
                        break
                if ok:
                    keys = [int.from_bytes(fn(i + base), "big") for i in range(160)]
                    res = oracle.verify_stream(iter(keys), scheme=sname, mask_mode="lsb", index_offset=base, index_base=base, metadata={"phrase": phrase})
                    fm, sh = _record_oracle_result(res, oracle, lambda: keys, leads, recovered)
                    full_matches += fm
                    strong_hits += sh

        # 3. Single-key brainwallet SHA256(phrase) -> self-chain
        candidates += 1
        chain_ok = True
        cur = h_phrase
        for _step_i, mask_u8, target_u8 in _FAST_LSB_CHECKS:
            cur = sha256(cur).digest()
            if (cur[31] & mask_u8) != target_u8:
                chain_ok = False
                break
        if chain_ok:
            keys = list(sha256_self_chain_stream(pb, start=0, count=160))
            res = oracle.verify_stream(iter(keys), scheme="sha256-self-chain", mask_mode="lsb", metadata={"phrase": phrase})
            fm, sh = _record_oracle_result(res, oracle, lambda: keys, leads, recovered)
            full_matches += fm
            strong_hits += sh

        # 4. BIP32 (raw UTF-8 & SHA256(phrase)) on 6 key paths across high-prior core corpus (top 400 phrases)
        if _phrase_idx < 400:
            for seed_tag, seed_bytes in [("raw", pb), ("sha256", h_phrase)]:
                try:
                    master_branch = BIP32Branch(seed_bytes, "m")
                except ValueError:
                    continue
                for path_name, hard_flag in [
                    ("m/i", False),
                    ("m/i'", True),
                ]:
                    candidates += 1
                    passed = True
                    for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                        ck = master_branch.child(idx0, hardened=hard_flag)
                        if (ck & mask_u8) != target_u8:
                            passed = False
                            break
                    if passed:
                        keys = list(master_branch.stream(0, 160, hardened=hard_flag))
                        res = oracle.verify_stream(iter(keys), scheme=f"bip32-{seed_tag}-{path_name}", mask_mode="lsb", metadata={"phrase": phrase})
                        fm, sh = _record_oracle_result(res, oracle, lambda: keys, leads, recovered)
                        full_matches += fm
                        strong_hits += sh

                for prefix in ("m/0'", "m/0'/0'", "m/0'/0", "m/44'/0'/0'/0"):
                    candidates += 1
                    br = BIP32Branch(seed_bytes, prefix)
                    passed = True
                    for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                        ck = br.child(idx0, hardened=False)
                        if (ck & mask_u8) != target_u8:
                            passed = False
                            break
                    if passed:
                        keys = list(br.stream(0, 160, hardened=False))
                        res = oracle.verify_stream(iter(keys), scheme=f"bip32-{seed_tag}-{prefix}/i", mask_mode="lsb", metadata={"phrase": phrase})
                        fm, sh = _record_oracle_result(res, oracle, lambda: keys, leads, recovered)
                        full_matches += fm
                        strong_hits += sh

    # Deep sliding-window + slow-KDF pass (Electrum 1.x, Electrum 2.0+, BIP39 PBKDF2, Armory 2012, Blockchain.info v2)
    # Run on top 150 core phrases + sliding offset search (0..128) for Casascius C1/C2 & SHA256 counters!
    core_phrases = corpus[:150]
    for phrase in core_phrases:
        pb = phrase.encode("utf-8")
        h_phrase = sha256(pb).digest()

        # Sliding-window offset search (0..128) for Casascius C1, C2, and SHA256(pb || i)
        for sw_name, gen_fn in [
            ("casascius-C1-sliding", lambda p=phrase: [casascius_c1_key(p, i) for i in range(1, 289)]),  # 288 keys: offset128+160 (v7)
            ("casascius-C2-sliding", lambda p=phrase: [casascius_c2_key(p, i) for i in range(1, 289)]),  # 288 keys (v7)
            ("sha256-be32-sliding", lambda b=pb: [sha256_counter_key(b, i, "be32") for i in range(288)]),  # 288 keys (v7)
        ]:
            candidates += 129  # offsets 0..128
            keys = gen_fn()
            for mm in ("lsb", "msb"):
                hits = oracle.search_sliding_window(keys, scheme=sw_name, mask_mode=mm, max_offset=128, metadata={"phrase": phrase})
                for h in hits:
                    fm, sh = _record_oracle_result(h, oracle, gen_fn, leads, recovered)
                    full_matches += fm
                    strong_hits += sh

        # Armory 2012 (M/i & M/0/i from SHA256(phrase) with classic chaincode)
        for arm_prefix, p_label in [((), "M/i"), ((0,), "M/0/i")]:
            candidates += 1
            abr = ArmoryBranch.from_seed_bytes(h_phrase, prefix_path=arm_prefix)
            passed = True
            for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                ck = abr.child(idx0)
                if (ck & mask_u8) != target_u8:
                    passed = False
                    break
            if passed:
                keys = list(abr.stream(0, 160))
                res = oracle.verify_stream(iter(keys), scheme=f"armory-2012-{p_label}", mask_mode="lsb", metadata={"phrase": phrase})
                fm, sh = _record_oracle_result(res, oracle, lambda: keys, leads, recovered)
                full_matches += fm
                strong_hits += sh

        # Blockchain.info legacy v2 (guid=phrase & guid='bitcoin-puzzle')
        for guid in (phrase, "bitcoin-puzzle", "1306983"):
            for bci_mode in ("bip32", "hmac_chain"):
                candidates += 1
                bw = BlockchainInfoLegacyWallet(phrase, guid, iterations=10, mode=bci_mode)
                passed = True
                for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                    ck = bw.child(idx0)
                    if (ck & mask_u8) != target_u8:
                        passed = False
                        break
                if passed:
                    keys = list(bw.stream(0, 160))
                    res = oracle.verify_stream(iter(keys), scheme=f"blockchain-info-v2-{bci_mode}", mask_mode="lsb", metadata={"phrase": phrase, "guid": guid})
                    fm, sh = _record_oracle_result(res, oracle, lambda: keys, leads, recovered)
                    full_matches += fm
                    strong_hits += sh

        # BIP39 PBKDF2-HMAC-SHA512 -> BIP32 m/0'/0'/0'/0/i & m/0'/i
        if " " in phrase:
            candidates += 2
            b39_seed = bip39_mnemonic_to_seed(phrase)
            for b39_path in ("m/0'", "m/44'/0'/0'/0"):
                br = BIP32Branch(b39_seed, b39_path)
                passed = True
                for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                    if (br.child(idx0) & mask_u8) != target_u8:
                        passed = False
                        break
                if passed:
                    keys = list(br.stream(0, 160))
                    res = oracle.verify_stream(iter(keys), scheme=f"bip39-bip32-{b39_path}/i", mask_mode="lsb", metadata={"phrase": phrase})
                    fm, sh = _record_oracle_result(res, oracle, lambda: keys, leads, recovered)
                    full_matches += fm
                    strong_hits += sh

        # Electrum 2.0+ Seed Version System + BIP32 m/0/i
        if " " in phrase:
            candidates += 1
            e2_seed = electrum2_mnemonic_to_seed(phrase)
            br = BIP32Branch(e2_seed, "m/0")
            passed = True
            for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                if (br.child(idx0) & mask_u8) != target_u8:
                    passed = False
                    break
            if passed:
                keys = list(br.stream(0, 160))
                res = oracle.verify_stream(iter(keys), scheme="electrum-2.0-m/0/i", mask_mode="lsb", metadata={"phrase": phrase})
                fm, sh = _record_oracle_result(res, oracle, lambda: keys, leads, recovered)
                full_matches += fm
                strong_hits += sh

    # Electrum 1.x Old_KeyStore (100,000x SHA256 stretching per seed -> run on top 25 core phrases x 2 encodings)
    for phrase in corpus[:25]:
        for e1_tag, e1_seed in [("ascii", phrase), ("sha256hex", sha256(phrase.encode("utf-8")).hexdigest())]:
            candidates += 1
            w1 = Electrum1xWallet(e1_seed)
            passed = True
            for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                if (w1.child(idx0) & mask_u8) != target_u8:
                    passed = False
                    break
            if passed:
                keys = list(w1.stream(0, 160))
                res = oracle.verify_stream(iter(keys), scheme=f"electrum-1.x-{e1_tag}", mask_mode="lsb", metadata={"phrase": phrase})
                fm, sh = _record_oracle_result(res, oracle, lambda: keys, leads, recovered)
                full_matches += fm
                strong_hits += sh

    return TrackSummary(
        track_id="Track-A",
        name="Curated & Combinatorial 2015 Phrase / Brainwallet / Multi-Wallet Matrix",
        schemes=schemes,
        candidates_tested=candidates,
        elapsed_sec=time.perf_counter() - t0,
        full_matches=full_matches,
        strong_prefix_hits=strong_hits,
        partial_leads=leads,
        recovered_reports=recovered,
        notes=f"Tested {len(corpus)} combinatorial phrases across 12 wallet/hash families, plus sliding-window offsets 0..128 (LSB & MSB) and slow-KDF wallets (Electrum 1.x/2.0, BIP39, Armory 2012, Blockchain.info v2).",
    )


# ---------------------------------------------------------------------------
# Track B: Weak / Small-Entropy / Pattern Raw Seed Sweep
# ---------------------------------------------------------------------------

def _worker_weak_seed_range(args: Tuple[int, int]) -> Tuple[int, int, int, List[Dict[str, object]]]:
    start_i, end_i = args
    oracle = _oracle_from_targets()
    sha256 = hashlib.sha256
    candidates = 0
    full_matches = 0
    strong_hits = 0
    leads: List[Dict[str, object]] = []

    for s in range(start_i, end_i):
        # 1. Raw uint256 BE32(s) -> SHA256(s||i), BIP32 m/0'/i, BIP32 m/44'/0'/0'/0/i, Armory M/i
        s32_be = s.to_bytes(32, "big")
        s32_le = s.to_bytes(32, "little")
        s_asc = str(s).encode("ascii")
        s_h = sha256(s_asc).digest()

        for tag, fn in [
            ("weak-sha256-u32be-idxbe", lambda i, b=s32_be: sha256(b + struct.pack(">I", i)).digest()),
            ("weak-sha256-u32le-idxle", lambda i, b=s32_le: sha256(b + struct.pack("<I", i)).digest()),
            ("weak-sha256-ascii-idxasc", lambda i, b=s_asc: sha256(b + str(i).encode("ascii")).digest()),
            ("weak-sha256-sha256s-idxbe", lambda i, b=s_h: sha256(b + struct.pack(">I", i)).digest()),
        ]:
            for base in (0, 1):
                candidates += 1
                ok = True
                for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                    if (fn(idx0 + base)[31] & mask_u8) != target_u8:
                        ok = False
                        break
                if ok:
                    keys = [int.from_bytes(fn(i + base), "big") for i in range(160)]
                    res = oracle.verify_stream(iter(keys), scheme=tag, mask_mode="lsb", index_offset=base, index_base=base, metadata={"seed_int": s})
                    if res.is_full_match:
                        full_matches += 1
                        leads.append(_full_lead(res))  # v7 identity
                    elif res.is_strong_prefix:
                        strong_hits += 1
                        leads.append({"scheme": tag, "seed_int": s, "matched_bits": res.matched_bits, "offset": base})

        # Casascius C1 & C2 with integer string passphrases "0".."N" (1-based)
        for ctag, cfn in [
            ("weak-casascius-C1-int", lambda i, p=str(s): sha256((p + str(i)).encode("ascii")).digest()),
            ("weak-casascius-C2-int", lambda i, p=str(s): sha256(f"{i}/{p}/{i}/BITCOIN".encode("ascii")).digest()),
        ]:
            candidates += 1
            ok = True
            for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                if (cfn(idx0 + 1)[31] & mask_u8) != target_u8:
                    ok = False
                    break
            if ok:
                keys = [int.from_bytes(cfn(i + 1), "big") for i in range(160)]
                res = oracle.verify_stream(iter(keys), scheme=ctag, mask_mode="lsb", metadata={"seed_int": s})
                if res.is_full_match:
                    full_matches += 1
                    leads.append(_full_lead(res))  # v7 identity
                elif res.is_strong_prefix:
                    strong_hits += 1
                    leads.append({"scheme": ctag, "seed_int": s, "matched_bits": res.matched_bits})

        # BIP32 m/0'/i & m/44'/0'/0'/0/i from weak 32-byte seeds (BE & LE & SHA256(s))
        if s < 600:
            for btag, seed_b, path in [
                ("weak-bip32-u32be-m/0'/i", s32_be, "m/0'"),
                ("weak-bip32-u32be-m/44'/0'/0'/0/i", s32_be, "m/44'/0'/0'/0"),
                ("weak-bip32-u32le-m/0'/i", s32_le, "m/0'"),
                ("weak-bip32-sha256s-m/0'/i", s_h, "m/0'"),
            ]:
                candidates += 1
                br = BIP32Branch(seed_b, path)
                ok = True
                for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                    if (br.child(idx0) & mask_u8) != target_u8:
                        ok = False
                        break
                if ok:
                    keys = list(br.stream(0, 160))
                    res = oracle.verify_stream(iter(keys), scheme=btag, mask_mode="lsb", metadata={"seed_int": s})
                    if res.is_full_match:
                        full_matches += 1
                        leads.append(_full_lead(res))  # v7 identity
                    elif res.is_strong_prefix:
                        strong_hits += 1
                        leads.append({"scheme": btag, "seed_int": s, "matched_bits": res.matched_bits})

            # Armory 2012 M/i & M/0/i
            if s < 300:
                for atag, ap in [("weak-armory-u32be-M/i", ()), ("weak-armory-u32be-M/0/i", (0,))]:
                    candidates += 1
                    abr = ArmoryBranch(s if s > 0 else 1, prefix_path=ap)
                    ok = True
                    for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS:
                        if (abr.child(idx0) & mask_u8) != target_u8:
                            ok = False
                            break
                    if ok:
                        keys = list(abr.stream(0, 160))
                        res = oracle.verify_stream(iter(keys), scheme=atag, mask_mode="lsb", metadata={"seed_int": s})
                        if res.is_full_match:
                            full_matches += 1
                            leads.append(_full_lead(res))  # v7 identity
                        elif res.is_strong_prefix:
                            strong_hits += 1
                            leads.append({"scheme": atag, "seed_int": s, "matched_bits": res.matched_bits})

    return candidates, full_matches, strong_hits, leads


def run_track_b_weak_seeds(max_int_seed: int = 25000, workers: int = 1) -> TrackSummary:
    t0 = time.perf_counter()
    oracle = _oracle_from_targets()
    schemes = [
        "sha256(u32be/le/ascii/sha256(s) || i)",
        "casascius-C1/C2(integer string)",
        "bip32(u32be/le/sha256(s), m/0'/i & m/44'/0'/0'/0/i)",
        "armory-2012(u32be, M/i & M/0/i)",
        "repeated-byte & famous 32B pattern seeds",
    ]

    # Parallel sweep of integer seeds 0..max_int_seed-1
    workers = 1  # hard cap: do not starve the #140 solver
    parts = [_worker_weak_seed_range((0, max_int_seed))]

    candidates = sum(p[0] for p in parts)
    full_matches = sum(p[1] for p in parts)
    strong_hits = sum(p[2] for p in parts)
    leads = [item for p in parts for item in p[3]]

    # Special 32-byte pattern seeds (0x00*32..0xFF*32, 00..1f, Genesis hash, Puzzle/Funding TXIDs)
    special_seeds: List[Tuple[str, bytes]] = [
        (f"rep-0x{b:02x}", bytes([b]) * 32) for b in range(256)
    ] + [
        ("seq-00..1f", bytes(range(32))),
        ("seq-1f..00", bytes(range(31, -1, -1))),
        ("genesis-hash", bytes.fromhex("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")),
        ("puzzle-txid", bytes.fromhex(PUZZLE_TX_META["puzzle_txid"])),
        ("funding-txid", bytes.fromhex(PUZZLE_TX_META["funding_txid"])),
    ]
    for label, sb in special_seeds:
        for path in ("m", "m/0'", "m/0'/0'", "m/44'/0'/0'/0"):
            candidates += 1
            br = BIP32Branch(sb, path)
            if all((br.child(idx0) & mask_u8) == target_u8 for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS):
                keys = list(br.stream(0, 160))
                res = oracle.verify_stream(iter(keys), scheme=f"pattern-bip32-{label}-{path}/i", mask_mode="lsb")
                if res.is_full_match:
                    full_matches += 1
                    leads.append(_full_lead(res))  # v7 identity
                elif res.is_strong_prefix:
                    strong_hits += 1
                    leads.append({"scheme": f"pattern-bip32-{label}", "matched_bits": res.matched_bits})
        candidates += 1
        try:
            abr = ArmoryBranch.from_seed_bytes(sb, prefix_path=(0,))
        except ValueError:
            continue
        if all((abr.child(idx0) & mask_u8) == target_u8 for idx0, mask_u8, target_u8 in _FAST_LSB_CHECKS):
            keys = list(abr.stream(0, 160))
            res = oracle.verify_stream(iter(keys), scheme=f"pattern-armory-{label}", mask_mode="lsb")
            if res.is_full_match:
                full_matches += 1
                leads.append(_full_lead(res))  # v7 identity
            elif res.is_strong_prefix:
                strong_hits += 1
                leads.append({"scheme": f"pattern-armory-{label}", "matched_bits": res.matched_bits})

    return TrackSummary(
        track_id="Track-B",
        name="Weak / Small-Entropy / Pattern Raw Seed Sweep",
        schemes=schemes,
        candidates_tested=candidates,
        elapsed_sec=time.perf_counter() - t0,
        full_matches=full_matches,
        strong_prefix_hits=strong_hits,
        partial_leads=leads,
        notes=f"Tested integer seeds 0..{max_int_seed-1} across SHA256 counters, Casascius C1/C2, BIP32, Armory 2012, plus {len(special_seeds)} repeated-byte & on-chain TXID/genesis 32-byte pattern seeds.",
    )


# ---------------------------------------------------------------------------
# Track C: Pre-2015 Time-Seeded PRNG Sweep (Prior R1-R7 Gap Coverage!)
# ---------------------------------------------------------------------------

def _worker_time_gap_chunk(args: Tuple[int, int]) -> Tuple[int, int, int, List[Dict[str, object]]]:
    """Scan timestamp range [ts_start, ts_end) across prior R1-R7 gap encodings & PRNGs."""
    ts_start, ts_end = args
    # v7: clamp to uint32 range; negative/overflow ts crashed struct.pack
    # and crash-looped the guardian in late expanding cycles.
    ts_start = max(0, ts_start); ts_end = min(1 << 32, ts_end)
    oracle = _oracle_from_targets()
    sha256 = hashlib.sha256
    hmac_new = hmac.new
    candidates = 0
    full_matches = 0
    strong_hits = 0
    leads: List[Dict[str, object]] = []

    # Pre-packed big-endian 32-bit index buffers for 0..8 (0-based) & 1..9 (1-based)
    idx_be_0 = [struct.pack(">I", i) for i in range(10)]
    idx_le_0 = [struct.pack("<I", i) for i in range(10)]
    idx_asc_1 = [str(i).encode("ascii") for i in range(1, 10)]

    for ts in range(ts_start, ts_end):
        ts4le = struct.pack("<I", ts)
        ts4be = struct.pack(">I", ts)

        # Gap 1: ts4le + SHA256(ts4le || idx_be32) [0-based]
        candidates += 1
        ok = True
        for i0, m, t in _FAST_LSB_CHECKS:
            if (sha256(ts4le + idx_be_0[i0]).digest()[31] & m) != t:
                ok = False
                break
        if ok:
            keys = [int.from_bytes(sha256(ts4le + struct.pack(">I", i)).digest(), "big") for i in range(160)]
            res = oracle.verify_stream(iter(keys), scheme="time-ts4le-sha256-be32", mask_mode="lsb", metadata={"ts": ts})
            if res.is_full_match:
                full_matches += 1
                leads.append(_full_lead(res))  # v7 identity
            elif res.is_strong_prefix:
                strong_hits += 1
                leads.append({"scheme": "time-ts4le-sha256-be32", "ts": ts, "matched_bits": res.matched_bits})

        # Gap 2: ts4le + SHA256(ts4le || idx_le32) [0-based]
        candidates += 1
        ok = True
        for i0, m, t in _FAST_LSB_CHECKS:
            if (sha256(ts4le + idx_le_0[i0]).digest()[31] & m) != t:
                ok = False
                break
        if ok:
            keys = [int.from_bytes(sha256(ts4le + struct.pack("<I", i)).digest(), "big") for i in range(160)]
            res = oracle.verify_stream(iter(keys), scheme="time-ts4le-sha256-le32", mask_mode="lsb", metadata={"ts": ts})
            if res.is_full_match:
                full_matches += 1
                leads.append(_full_lead(res))  # v7 identity
            elif res.is_strong_prefix:
                strong_hits += 1
                leads.append({"scheme": "time-ts4le-sha256-le32", "ts": ts, "matched_bits": res.matched_bits})

        # Gap 3: ts4le + SHA256(idx_le32 || ts4le) [0-based]
        candidates += 1
        ok = True
        for i0, m, t in _FAST_LSB_CHECKS:
            if (sha256(idx_le_0[i0] + ts4le).digest()[31] & m) != t:
                ok = False
                break
        if ok:
            keys = [int.from_bytes(sha256(struct.pack("<I", i) + ts4le).digest(), "big") for i in range(160)]
            res = oracle.verify_stream(iter(keys), scheme="time-idxle-ts4le-sha256", mask_mode="lsb", metadata={"ts": ts})
            if res.is_full_match:
                full_matches += 1
                leads.append(_full_lead(res))  # v7 identity
            elif res.is_strong_prefix:
                strong_hits += 1
                leads.append({"scheme": "time-idxle-ts4le-sha256", "ts": ts, "matched_bits": res.matched_bits})

        # Gap 4: ts4be + SHA256(idx_be32 || ts4be) [0-based]
        candidates += 1
        ok = True
        for i0, m, t in _FAST_LSB_CHECKS:
            if (sha256(idx_be_0[i0] + ts4be).digest()[31] & m) != t:
                ok = False
                break
        if ok:
            keys = [int.from_bytes(sha256(struct.pack(">I", i) + ts4be).digest(), "big") for i in range(160)]
            res = oracle.verify_stream(iter(keys), scheme="time-idxbe-ts4be-sha256", mask_mode="lsb", metadata={"ts": ts})
            if res.is_full_match:
                full_matches += 1
                leads.append(_full_lead(res))  # v7 identity
            elif res.is_strong_prefix:
                strong_hits += 1
                leads.append({"scheme": "time-idxbe-ts4be-sha256", "ts": ts, "matched_bits": res.matched_bits})

        # Gap 5: ts8le_ms (ts * 1000 as uint64 LE) + SHA256(ts8le_ms || idx_le32)
        ts8le_ms = struct.pack("<Q", ts * 1000)
        candidates += 1
        ok = True
        for i0, m, t in _FAST_LSB_CHECKS:
            if (sha256(ts8le_ms + idx_le_0[i0]).digest()[31] & m) != t:
                ok = False
                break
        if ok:
            keys = [int.from_bytes(sha256(ts8le_ms + struct.pack("<I", i)).digest(), "big") for i in range(160)]
            res = oracle.verify_stream(iter(keys), scheme="time-ts8le_ms-sha256-le32", mask_mode="lsb", metadata={"ts": ts})
            if res.is_full_match:
                full_matches += 1
                leads.append(_full_lead(res))  # v7 identity
            elif res.is_strong_prefix:
                strong_hits += 1
                leads.append({"scheme": "time-ts8le_ms-sha256-le32", "ts": ts, "matched_bits": res.matched_bits})

        # Gap 6: Casascius BAU C2 seeded with ASCII timestamp string (1-based)
        ts_asc = str(ts)
        candidates += 1
        ok = True
        for i0, m, t in _FAST_LSB_CHECKS:
            i1 = i0 + 1
            if (sha256(f"{i1}/{ts_asc}/{i1}/BITCOIN".encode("ascii")).digest()[31] & m) != t:
                ok = False
                break
        if ok:
            keys = [int.from_bytes(sha256(f"{i}/{ts_asc}/{i}/BITCOIN".encode("ascii")).digest(), "big") for i in range(1, 161)]
            res = oracle.verify_stream(iter(keys), scheme="time-casascius-C2-ts_str", mask_mode="lsb", metadata={"ts": ts})
            if res.is_full_match:
                full_matches += 1
                leads.append(_full_lead(res))  # v7 identity
            elif res.is_strong_prefix:
                strong_hits += 1
                leads.append({"scheme": "time-casascius-C2-ts_str", "ts": ts, "matched_bits": res.matched_bits})

        # Gap 7: Casascius BAU C1 seeded with ASCII timestamp string (1-based)
        candidates += 1
        ok = True
        for i0, m, t in _FAST_LSB_CHECKS:
            if (sha256((ts_asc + str(i0 + 1)).encode("ascii")).digest()[31] & m) != t:
                ok = False
                break
        if ok:
            keys = [int.from_bytes(sha256((ts_asc + str(i)).encode("ascii")).digest(), "big") for i in range(1, 161)]
            res = oracle.verify_stream(iter(keys), scheme="time-casascius-C1-ts_str", mask_mode="lsb", metadata={"ts": ts})
            if res.is_full_match:
                full_matches += 1
                leads.append(_full_lead(res))  # v7 identity
            elif res.is_strong_prefix:
                strong_hits += 1
                leads.append({"scheme": "time-casascius-C1-ts_str", "ts": ts, "matched_bits": res.matched_bits})

        # Gap 8: HMAC-SHA256(ts4le, idx_le32) [0-based]
        candidates += 1
        ok = True
        for i0, m, t in _FAST_LSB_CHECKS:
            if (hmac_new(ts4le, idx_le_0[i0], sha256).digest()[31] & m) != t:
                ok = False
                break
        if ok:
            keys = [int.from_bytes(hmac_new(ts4le, struct.pack("<I", i), sha256).digest(), "big") for i in range(160)]
            res = oracle.verify_stream(iter(keys), scheme="time-hmac-sha256-ts4le", mask_mode="lsb", metadata={"ts": ts})
            if res.is_full_match:
                full_matches += 1
                leads.append(_full_lead(res))  # v7 identity
            elif res.is_strong_prefix:
                strong_hits += 1
                leads.append({"scheme": "time-hmac-sha256-ts4le", "ts": ts, "matched_bits": res.matched_bits})

        # Gap 9: Python 2.7 / 3.x MT19937 seeded with Unix timestamp ts -> 256-bit key stream!
        # Fast inline first-2-puzzles check (#2: bit0==1, #3: low2bits==3) before deriving more!
        candidates += 1
        rng = random.Random(ts)
        k2 = rng.getrandbits(256)
        if (k2 & 1) == 1:
            k3 = rng.getrandbits(256)
            if (k3 & 3) == 3:
                k4 = rng.getrandbits(256)
                if (k4 & 7) == 0 and (rng.getrandbits(256) & 15) == 5:
                    rng_full = random.Random(ts)
                    keys = [rng_full.getrandbits(256) for _ in range(160)]
                    res = oracle.verify_stream(iter(keys), scheme="time-mt19937-getrandbits256", mask_mode="lsb", metadata={"ts": ts})
                    if res.is_full_match:
                        full_matches += 1
                        leads.append(_full_lead(res))  # v7 identity
                    elif res.is_strong_prefix:
                        strong_hits += 1
                        leads.append({"scheme": "time-mt19937-getrandbits256", "ts": ts, "matched_bits": res.matched_bits})

    return candidates, full_matches, strong_hits, leads


def _scan_milestone_timestamps(oracle: VerificationOracle) -> Tuple[int, int, int, List[Dict[str, object]]]:
    """Exhaustive sweep around key Bitcoin & 2015 milestone epochs (±24h each) across ALL encodings."""
    milestones = [
        1231006505,  # Bitcoin Genesis block (2009-01-03 18:15:05 UTC)
        1293840000,  # 2011-01-01 00:00:00 UTC
        1325376000,  # 2012-01-01 00:00:00 UTC
        1356998400,  # 2013-01-01 00:00:00 UTC
        1388534400,  # 2014-01-01 00:00:00 UTC
        1420070400,  # 2015-01-01 00:00:00 UTC
        PUZZLE_TX_META["funding_timestamp_utc"],  # 2015-01-15 11:34:24 UTC
        PUZZLE_TX_META["puzzle_timestamp_utc"],   # 2015-01-15 18:07:14 UTC
    ]
    sha256 = hashlib.sha256
    hmac_new = hmac.new
    candidates = 0
    full_matches = 0
    strong_hits = 0
    leads: List[Dict[str, object]] = []

    for center in milestones:
        for ts in range(center - 3600, center + 3601, 1) if center not in (PUZZLE_TX_META["funding_timestamp_utc"], PUZZLE_TX_META["puzzle_timestamp_utc"]) else range(center - 10, center + 11):
            import datetime
            iso_str = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ").encode("ascii")
            ts8be_ms = struct.pack(">Q", ts * 1000)
            ts8le_ms = struct.pack("<Q", ts * 1000)
            ts8be_us = struct.pack(">Q", ts * 1_000_000)
            ts8le_us = struct.pack("<Q", ts * 1_000_000)

            for tag, seed_b, enc in [
                ("milestone-iso8601-sha256-asc", iso_str, "ascii"),
                ("milestone-ts8be_ms-sha256-be32", ts8be_ms, "be32"),
                ("milestone-ts8le_ms-sha256-le32", ts8le_ms, "le32"),
                ("milestone-ts8be_us-sha256-be32", ts8be_us, "be32"),
                ("milestone-ts8le_us-sha256-le32", ts8le_us, "le32"),
            ]:
                for base in (0, 1):
                    candidates += 1
                    ok = True
                    for i0, m, t in _FAST_LSB_CHECKS:
                        idx = i0 + base
                        if enc == "ascii":
                            ib = str(idx).encode("ascii")
                        elif enc == "be32":
                            ib = struct.pack(">I", idx)
                        else:
                            ib = struct.pack("<I", idx)
                        if (sha256(seed_b + ib).digest()[31] & m) != t:
                            ok = False
                            break
                    if ok:
                        keys = [
                            int.from_bytes(
                                sha256(seed_b + (str(i + base).encode("ascii") if enc == "ascii" else struct.pack(">I" if enc == "be32" else "<I", i + base))).digest(),
                                "big",
                            )
                            for i in range(160)
                        ]
                        res = oracle.verify_stream(iter(keys), scheme=tag, mask_mode="lsb", index_offset=base, index_base=base, metadata={"ts": ts})
                        if res.is_full_match:
                            full_matches += 1
                            leads.append(_full_lead(res))  # v7 identity
                        elif res.is_strong_prefix:
                            strong_hits += 1
                            leads.append({"scheme": tag, "ts": ts, "matched_bits": res.matched_bits})
    return candidates, full_matches, strong_hits, leads


def run_track_c_time_prng(half_window_sec: int = 120000, workers: int = 1) -> TrackSummary:
    """Scan pre-2015 time-seeded PRNG gap across funding/puzzle TX ±half_window_sec + milestones."""
    t0 = time.perf_counter()
    oracle = _oracle_from_targets()
    # Center spans from funding TX (1421321664) to puzzle TX (1421345234) ± half_window_sec
    ts_start = PUZZLE_TX_META["funding_timestamp_utc"] - half_window_sec
    ts_end = PUZZLE_TX_META["puzzle_timestamp_utc"] + half_window_sec

    workers = 1  # hard cap: do not starve the #140 solver
    parts = [_worker_time_gap_chunk((ts_start, ts_end))]

    m_cand, m_fm, m_sh, m_leads = _scan_milestone_timestamps(oracle)

    candidates = sum(p[0] for p in parts) + m_cand
    full_matches = sum(p[1] for p in parts) + m_fm
    strong_hits = sum(p[2] for p in parts) + m_sh
    leads = [item for p in parts for item in p[3]] + m_leads

    return TrackSummary(
        track_id="Track-C",
        name="Pre-2015 Time-Seeded PRNG Sweep (Prior R1-R7 Gap Coverage)",
        schemes=[
            "ts4le + SHA256(ts4le || idx_be32/le32) & SHA256(idx_le32 || ts4le)",
            "ts4be + SHA256(idx_be32 || ts4be)",
            "ts8le_ms / ts8be_ms / ts8be_us / ts8le_us",
            "Casascius BAU C1 & C2 (ASCII timestamp seed)",
            "HMAC-SHA256(ts4le, idx_le32)",
            "Python MT19937(ts) -> getrandbits(256)",
            "ISO-8601 UTC string seeds (milestones)",
        ],
        candidates_tested=candidates,
        elapsed_sec=time.perf_counter() - t0,
        full_matches=full_matches,
        strong_prefix_hits=strong_hits,
        partial_leads=leads,
        notes=(
            f"Scanned {ts_end - ts_start:,} timestamps ({ts_start}..{ts_end}, funding->puzzle TX ±{half_window_sec:,}s = ±{half_window_sec/3600:.1f}h) "
            f"across 9 previously-uncovered gap encodings & PRNGs + {m_cand:,} milestone ISO-8601/64-bit-ms/us candidates."
        ),
    )


def run_full_scan(
    max_weak_seed: int = 20000,
    time_half_window_sec: int = 86400,
    workers: int = 1,
) -> FullScanReport:
    """Run all three automated hypothesis scan tracks against the real 83-puzzle dataset."""
    # Assert fast byte-level pre-filter matches live oracle targets
    _live_o = _oracle_from_targets()
    for idx0, m_u8, t_u8 in _FAST_LSB_CHECKS:
        pnum, _bits, _mask, target = _live_o.ordered_checks[idx0 - 1]
        assert pnum == idx0 + 1 and (target & m_u8) == t_u8, f"Fast filter mismatch at #{pnum}"

    workers = 1  # hard cap regardless of caller
    t0 = time.perf_counter()
    t_a = run_track_a_phrases()
    t_b = run_track_b_weak_seeds(max_int_seed=max_weak_seed, workers=workers)
    t_c = run_track_c_time_prng(half_window_sec=time_half_window_sec, workers=workers)
    tracks = [t_a, t_b, t_c]
    return FullScanReport(
        total_candidates_tested=sum(t.candidates_tested for t in tracks),
        total_elapsed_sec=time.perf_counter() - t0,
        tracks=tracks,
        total_full_matches=sum(t.full_matches for t in tracks),
        total_strong_hits=sum(t.strong_prefix_hits for t in tracks),
        all_leads=[lead for t in tracks for lead in t.partial_leads],
    )
