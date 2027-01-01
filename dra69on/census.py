"""Pre-2015 Bitcoin Key/Wallet Generator Census, Forensic Standards & Ruled-Out Catalogue.

Covers every major Bitcoin private-key / HD wallet / PRNG generator existing on or before
2015-01-15 (Puzzle TX 08389f34... block 339085, 2015-01-15 18:07:14 UTC), documents whether
on-chain compressed outputs constrain the *source* key generator, and defines strict
cryptographic evidence thresholds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Sequence


@dataclass(frozen=True)
class GeneratorCensusEntry:
    code: str
    name: str
    active_window: str
    available_by_2015_01_15: bool
    determinism_class: str  # "HD deterministic", "Seeded deterministic", "CSPRNG (non-deterministic)", "Mixed"
    key_derivation_summary: str
    compression_behavior: str
    harness_status: str  # "Implemented & verified", "Implemented (PRNG family)", "Unpredictable OS CSPRNG"
    notes: str


PRE_2015_GENERATOR_CENSUS: List[GeneratorCensusEntry] = [
    GeneratorCensusEntry(
        code="G01",
        name="BIP32 Reference / Trezor / pybitcointools / pycoin / NBitcoin",
        active_window="2012-02-11 (BIP32) .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="HD deterministic",
        key_derivation_summary="HMAC-SHA512('Bitcoin seed', S) -> CKDpriv hardened/normal -> (k_par + tweak) mod N",
        compression_behavior="Compressed by default in BIP32/Trezor; configurable in pybitcointools/pycoin",
        harness_status="Implemented & verified",
        notes="Paths m/i, m/0'/i, m/0'/0'/i, m/44'/0'/0'/0/i, m/44'/0'/0'/1/i, m/i' tested with both BIP39 PBKDF2 and raw seeds.",
    ),
    GeneratorCensusEntry(
        code="G02",
        name="BIP39 Mnemonic + BIP32/BIP44 (Trezor / python-mnemonic)",
        active_window="2013-09-10 (BIP39) .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="HD deterministic",
        key_derivation_summary="PBKDF2-HMAC-SHA512(NFKD(mnemonic), 'mnemonic'+passphrase, 2048, 64B) -> BIP32",
        compression_behavior="Compressed",
        harness_status="Implemented & verified",
        notes="Supports curated phrase lists, raw-seed BIP39 stretching, and standard BIP44 m/44'/0'/0'/0/i.",
    ),
    GeneratorCensusEntry(
        code="G03",
        name="Electrum 1.x (Old_KeyStore, pre-2.0 deterministic)",
        active_window="2011-11-05 .. 2015-01-15+ (2.0 released 2015-11)",
        available_by_2015_01_15=True,
        determinism_class="Seeded deterministic",
        key_derivation_summary="100,000x SHA256(x + hex_seed_ascii) -> secexp; priv(c,n) = (secexp + SHA256d('n:c:' || mpk64)) mod N",
        compression_behavior="Uncompressed addresses in stock GUI (raw K_n can still be emitted compressed by custom script)",
        harness_status="Implemented & verified",
        notes="On-chain compressed puzzle outputs do NOT rule out Electrum 1.x as source K_n generator; 1x & 0x index offsets tested.",
    ),
    GeneratorCensusEntry(
        code="G04",
        name="Electrum 2.0+ Seed Version System (spec drafted 2014-2015)",
        active_window="2014 (design) / 2015-11 (release)",
        available_by_2015_01_15=True,
        determinism_class="HD deterministic",
        key_derivation_summary="HMAC-SHA512('Seed version', mnemonic) prefix 01/100/101 + PBKDF2-HMAC-SHA512('electrum'+pass, 2048) -> BIP32",
        compression_behavior="Compressed",
        harness_status="Implemented & verified",
        notes="Included proactively even though final 2.0 release post-dated 2015-01-15.",
    ),
    GeneratorCensusEntry(
        code="G05",
        name="Armory 2012-2015 HD Wallet (HDWalletCrypto::ChildKeyDeriv)",
        active_window="2012-05 .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="HD deterministic",
        key_derivation_summary="HMAC-SHA512(chain, pub_uncomp65 || BE32(i)) -> child = (priv * mult) mod N, chain = mac[32:]",
        compression_behavior="Uncompressed in classic Armory; compressed optional; raw K_n usable in custom script",
        harness_status="Implemented & verified",
        notes="Bit-exact verified against all 6 etotheipi/2513316 C++ vectors + classic root chaincode HMAC-SHA256.",
    ),
    GeneratorCensusEntry(
        code="G06",
        name="Casascius Bitcoin Address Utility (BAU) C1 & C2",
        active_window="2011-08-03 (C2) / 2012-11-07 (C1) .. 2015+",
        available_by_2015_01_15=True,
        determinism_class="Seeded deterministic",
        key_derivation_summary="C1: SHA256(passphrase + str(i)); C2: SHA256(f'{i}/{passphrase}/{i}/BITCOIN') (1-based i=1..n)",
        compression_behavior="Uncompressed WIFs by default; raw 256-bit private keys directly feedable into custom P2PKH builder",
        harness_status="Implemented & verified",
        notes="C2 was omitted in prior R1-R7 sweeps; both C1 & C2 are implemented and verified against official BAU vectors.",
    ),
    GeneratorCensusEntry(
        code="G07",
        name="Blockchain.info My Wallet v1 / v2",
        active_window="2011 .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="HD deterministic",
        key_derivation_summary="PBKDF2-HMAC-SHA1(pass, guid, 10..2000) -> BIP32 m/0'/0/i or iterative HMAC-SHA256 chain",
        compression_behavior="Compressed from late 2013/2014 onward",
        harness_status="Implemented & verified",
        notes="Supports both BIP32 m/0'/0/i and legacy iterative HMAC-SHA256 deterministic chains.",
    ),
    GeneratorCensusEntry(
        code="G08",
        name="Bitcoin Core / Bitcoin-Qt 0.1 - 0.9 (keypool / CKeyStore)",
        active_window="2009-01-03 .. 2015-01-15+ (0.10.0 released 2015-02-16)",
        available_by_2015_01_15=True,
        determinism_class="CSPRNG (non-deterministic)",
        key_derivation_summary="Sequential keypool indices drawn from OpenSSL RAND_bytes (256-bit CSPRNG); NOT BIP32 HD",
        compression_behavior="Uncompressed by default prior to 0.6+; compressed optional via -addmultisig / custom patch / 0.10+",
        harness_status="Unpredictable OS CSPRNG",
        notes="Key insight: Core 0.9 keypool outputs consecutive wallet indices, but keys are OpenSSL RAND_bytes unless RNG was compromised/seeded deterministically.",
    ),
    GeneratorCensusEntry(
        code="G09",
        name="MultiBit Classic / BitcoinJ DeterministicKeyChain",
        active_window="2011 .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="HD deterministic",
        key_derivation_summary="BIP32 m/0'/0/i (or deterministic seed AES-encrypted in wallet protobuf)",
        compression_behavior="Compressed (BitcoinJ default)",
        harness_status="Implemented & verified",
        notes="Covered by BIP32 m/0'/0/i & m/i streams.",
    ),
    GeneratorCensusEntry(
        code="G10",
        name="Bitcoin Wallet for Android (Schildbach / BitcoinJ)",
        active_window="2011 .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="Mixed",
        key_derivation_summary="Early: SecureRandom keypool; 2013+: BIP32 deterministic m/0'/0/i from wallet entropy/mnemonic",
        compression_behavior="Compressed",
        harness_status="Implemented & verified",
        notes="Deterministic mode covered by BIP32 m/0'/0/i.",
    ),
    GeneratorCensusEntry(
        code="G11",
        name="BitAddress.org / Vanitygen / Vanilla JS / SJCL",
        active_window="2011 .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="Mixed",
        key_derivation_summary="Non-deterministic window.crypto / ARC4 mouse-seeded PRNG, OR brainwallet SHA256(passphrase)",
        compression_behavior="Uncompressed default (BitAddress/Vanitygen), compressed optional",
        harness_status="Implemented & verified",
        notes="Brainwallet SHA256(passphrase) + SHA256d(passphrase) + custom counter variants covered.",
    ),
    GeneratorCensusEntry(
        code="G12",
        name="pybitcointools / brainwallet.org / custom Python scripts",
        active_window="2012 .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="Seeded deterministic",
        key_derivation_summary="SHA256(seed || i), SHA256(i || seed), HMAC-SHA256/512, SHA256 self-chaining, random.seed(int)",
        compression_behavior="Compressed & uncompressed both trivial via encode_pubkey(..., 'compressed')",
        harness_status="Implemented & verified",
        notes="High-prior suspect for a 256-output custom puzzle script (outputs (i+1)*100000 sat in deterministic order).",
    ),
    GeneratorCensusEntry(
        code="G13",
        name="Time-Seeded / 32-bit Weak PRNG Scripts (C/Python/PHP/Go)",
        active_window="2009 .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="Seeded deterministic",
        key_derivation_summary="seed = time(NULL) / gettimeofday ms / ISO-8601 -> SHA256(ts||i), MT19937(ts), LCG(ts), HMAC(ts, i)",
        compression_behavior="Compressed or uncompressed via library call",
        harness_status="Implemented (PRNG family)",
        notes="Covers ts4be, ts4le, ts8be/le ms/us, ASCII timestamp, ISO-8601 across TX window ±7d + milestone epochs.",
    ),
    GeneratorCensusEntry(
        code="G14",
        name="OpenSSL CLI / libbitcoin / sx / bitcoin-ruby / Bitcore",
        active_window="2011 .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="Mixed",
        key_derivation_summary="OpenSSL EC_KEY_generate_key (CSPRNG) or BIP32 HD (libbitcoin/Bitcore/bitcoin-ruby)",
        compression_behavior="Compressed default in libbitcoin/Bitcore",
        harness_status="Implemented & verified",
        notes="Deterministic BIP32 and SHA256-counter paths covered; OS CSPRNG keys non-reproducible without RNG state.",
    ),
    GeneratorCensusEntry(
        code="G15",
        name="DarkWallet / Stealth / HD Paper Generators (2014-2015)",
        active_window="2014 .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="HD deterministic",
        key_derivation_summary="BIP32 m/44'/0'/0'/0/i or custom passphrase -> BIP32",
        compression_behavior="Compressed",
        harness_status="Implemented & verified",
        notes="Covered by BIP32/BIP44 branches.",
    ),
    GeneratorCensusEntry(
        code="G16",
        name="Casascius MiniKey / Physical Coin Batch Generators",
        active_window="2011 .. 2015+",
        available_by_2015_01_15=True,
        determinism_class="Seeded deterministic",
        key_derivation_summary="MiniKey 'S...' (<=30 chars, SHA256(mk+'?')[0]==0) -> SHA256(mk), or BAU C1/C2 batch export",
        compression_behavior="Uncompressed WIF default; private scalar directly extractable",
        harness_status="Implemented & verified",
        notes="BAU C1 & C2 batch derivations covered across 0-based, 1-based, and sliding offsets.",
    ),
    GeneratorCensusEntry(
        code="G17",
        name="Coinbase / BitPay / BitGo / GreenAddress (2013-2015 HD)",
        active_window="2013 .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="HD deterministic",
        key_derivation_summary="BIP32 m/0/i, m/0'/0/i, m/0'/1/i, or multisig BIP32 cosigner trees",
        compression_behavior="Compressed",
        harness_status="Implemented & verified",
        notes="Covered by BIP32 branch matrix; server-side HSM entropy non-reproducible unless weak seed.",
    ),
    GeneratorCensusEntry(
        code="G18",
        name="Deterministic Testnet / Academic / Challenge Scripts (SHA512/PBKDF2/scrypt)",
        active_window="2010 .. 2015-01-15+",
        available_by_2015_01_15=True,
        determinism_class="Seeded deterministic",
        key_derivation_summary="SHA512(seed||i), PBKDF2-HMAC-SHA256/SHA512, iterated SHA256, counter modes",
        compression_behavior="Typically compressed (since puzzle explicitly encodes compressed P2PKH)",
        harness_status="Implemented & verified",
        notes="All major custom hash/counter encodings (BE/LE 32/64/ASCII, seed-first & index-first) implemented.",
    ),
]


@dataclass(frozen=True)
class EvidenceStandard:
    tier: str
    min_matched_puzzles: str
    min_matched_bits: int
    false_positive_prob: str
    action_required: str


EVIDENCE_STANDARDS: List[EvidenceStandard] = [
    EvidenceStandard(
        tier="Tier 0 — Cryptographic Proof (Key Recovery)",
        min_matched_puzzles="83 / 83 solved puzzles (100%)",
        min_matched_bits=3767,
        false_positive_prob="2^-3767 (~10^-1134)",
        action_required=(
            "Irrefutable proof. Immediately derive all 160 puzzle keys (#1..#160), verify all 83 "
            "known pubkeys/addresses AND all 5 unsolved exposed pubkeys (#140, #145, #150, #155, #160), "
            "and archive seed, derivation scheme, path, index offset, and masking rule."
        ),
    ),
    EvidenceStandard(
        tier="Tier 1 — High-Priority Forensic Lead",
        min_matched_puzzles=">= 10 consecutive puzzles (e.g., #2..#11)",
        min_matched_bits=55,
        false_positive_prob="2^-55 (~2.8 x 10^-17)",
        action_required=(
            "Practically impossible by chance even across 2^32 candidates (expected noise < 2^-23). "
            "Inspect indexing offset, endianness, masking variant, or key-skipping around first mismatch."
        ),
    ),
    EvidenceStandard(
        tier="Tier 2 — Investigative Near-Miss",
        min_matched_puzzles="6..9 consecutive puzzles (#2..#7..#10)",
        min_matched_bits=28,
        false_positive_prob="2^-28 (~3.7 x 10^-9)",
        action_required=(
            "Can occur as false positives in multi-million sweeps (e.g. ~5 hits per 2^32 trials). "
            "Cross-check immediately against puzzles #10..#20 (adds 145 bits -> 173 bits total)."
        ),
    ),
    EvidenceStandard(
        tier="Tier 3 — Statistical Noise / Rejected",
        min_matched_puzzles="<= 5 puzzles (#2..#6)",
        min_matched_bits=15,
        false_positive_prob="2^-15 (~3.1 x 10^-5)",
        action_required="Expected random coincidence during bulk sweeps; automatically rejected by oracle.",
    ),
]


@dataclass
class RuledOutRecord:
    category: str
    schemes_tested: str
    seed_or_input_space: str
    masks_and_offsets: str
    candidates_tested: int
    hits: int
    source: str


def get_baseline_ruled_out_records() -> List[RuledOutRecord]:
    """Prior published negative results (R1-R7 from lutfiEmre/bitcoin-puzzle-71-research)
    plus architectural exclusions."""
    return [
        RuledOutRecord(
            category="Prior R1-R4: Phrase / Brainwallet / Puzzle-Context Dictionaries",
            schemes_tested="SHA256, SHA256d, Casascius C1, Electrum 1.x, Electrum 2.0, BIP32 (m/i, m/0'/i, m/0'/0'/i)",
            seed_or_input_space="Curated 2015-era puzzle/Bitcoin phrases, quotes, saatoshi_rising strings",
            masks_and_offsets="LSB leading-1, BE32/BE64/ASCII-BE index encodings",
            candidates_tested=500000,
            hits=0,
            source="Prior R1-R7 baseline (lutfiEmre/bitcoin-puzzle-71-research)",
        ),
        RuledOutRecord(
            category="Prior R5-R7: TX Timestamp Window (BE32-only gap)",
            schemes_tested="SHA256, Casascius C1, Electrum 1.x/2.0, BIP32 (ts4be only)",
            seed_or_input_space="TX_TS ±6h / ±24h / ±72h around 1421321664 & 1421345234",
            masks_and_offsets="LSB leading-1, mask_be / mask_le",
            candidates_tested=2500000,
            hits=0,
            source="Prior R1-R7 baseline (note: ts4le, ts8*, ISO-8601, BIP44, Casascius C2, Armory were UNTESTED)",
        ),
        RuledOutRecord(
            category="Architectural: Unseeded OS CSPRNG (Core 0.9 OpenSSL RAND_bytes)",
            schemes_tested="Bitcoin Core 0.1-0.9 keypool (RAND_bytes), BitAddress window.crypto, Vanitygen",
            seed_or_input_space="Full 256-bit uniform OS CSPRNG entropy (2^256)",
            masks_and_offsets="Any",
            candidates_tested=0,
            hits=0,
            source="Cryptographic infeasibility unless creator RNG was biased, time-seeded, or brain-seeded",
        ),
        RuledOutRecord(
            category="Statistical: Weak Linear / Periodic / Biased Bit Generators",
            schemes_tested="LFSR, short-period PRNGs, biased bit sources, modular residue skew",
            seed_or_input_space="All 3,767 leaked bits across 83 solved puzzles",
            masks_and_offsets="LSB stream & per-bit-position / Hamming-weight / DFT / Berlekamp-Massey",
            candidates_tested=3767,
            hits=0,
            source="Live statistical audit (20/20 NIST-style tests PASS, alpha=0.01)",
        ),
    ]
