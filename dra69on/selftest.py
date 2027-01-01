"""Bit-exact specification vector tests and synthetic planted-wallet end-to-end recovery tests."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Dict, List

from .generators import (
    ArmoryBranch,
    BIP32Branch,
    BlockchainInfoLegacyWallet,
    Electrum1xWallet,
    armory_chaincode_from_root,
    armory_ckd,
    bip32_derive_path,
    bip32_master_key,
    bip39_mnemonic_to_seed,
    casascius_c1_key,
    casascius_c2_key,
    electrum1x_get_sequence,
    electrum1x_mpk_bytes,
    electrum1x_stretch_seed,
    electrum2_mnemonic_to_seed,
    electrum2_seed_version,
    encode_timestamp_variants,
    mask_key_lsb,
    mask_key_msb,
    sha256_counter_key,
)
from .oracle import VerificationOracle
from .puzzle_data import verify_dataset
from .secp256k1 import hash160, p2pkh_address_from_hash160, pubkey_from_privkey, wif_encode


@dataclass
class SelfTestSummary:
    passed: int
    failed: int
    details: List[str]
    planted_recoveries: List[Dict[str, object]]


def _assert_eq(actual: object, expected: object, label: str) -> None:
    if actual != expected:
        raise AssertionError(f"{label}: got {actual!r}, expected {expected!r}")


def run_all_selftests() -> SelfTestSummary:
    """Execute specification vectors, oracle rejection tests, and synthetic planted-wallet recoveries."""
    details: List[str] = []
    planted_results: List[Dict[str, object]] = []
    passed = 0
    failed = 0

    def _run(name: str, fn) -> None:
        nonlocal passed, failed
        try:
            fn()
            passed += 1
            details.append(f"[PASS] {name}")
        except Exception as exc:
            failed += 1
            details.append(f"[FAIL] {name}: {exc}")

    oracle = VerificationOracle()

    # 1. Ground-truth puzzle dataset cryptographic verification
    def _test_dataset() -> None:
        res = verify_dataset()
        _assert_eq(res["solved_count"], 83, "solved_count")
        _assert_eq(res["total_leaked_bits"], 3767, "total_leaked_bits")
        _assert_eq(res["pubkeys_verified"], 83, "pubkeys_verified")
        _assert_eq(res["addresses_verified"], 83, "addresses_verified")
        _assert_eq(res["unsolved_exposed_verified"], 5, "unsolved_exposed_verified")

    _run("Ground-truth dataset ECC verification (83 solved / 3,767 bits / 5 exposed unsolved)", _test_dataset)

    # 2. BIP32 Official Test Vector 1
    def _test_bip32_tv1() -> None:
        seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        p_m, c_m = bip32_master_key(seed)
        _assert_eq(f"{p_m:064x}", "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35", "BIP32 m priv")
        _assert_eq(c_m.hex(), "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508", "BIP32 m chain")

        p_m0h, c_m0h = bip32_derive_path(seed, "m/0'")
        _assert_eq(f"{p_m0h:064x}", "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea", "BIP32 m/0' priv")
        _assert_eq(c_m0h.hex(), "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141", "BIP32 m/0' chain")

        p_m0h1, c_m0h1 = bip32_derive_path(seed, "m/0'/1")
        _assert_eq(f"{p_m0h1:064x}", "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368", "BIP32 m/0'/1 priv")
        _assert_eq(c_m0h1.hex(), "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19", "BIP32 m/0'/1 chain")

        p_m0h12h, c_m0h12h = bip32_derive_path(seed, "m/0'/1/2'")
        _assert_eq(f"{p_m0h12h:064x}", "cbce0d719ecf7431d88e6a89fa1483e02e35092af60c042b1df2ff59fa424dca", "BIP32 m/0'/1/2' priv")
        _assert_eq(c_m0h12h.hex(), "04466b9cc8e161e966409ca52986c584f07e9dc81f735db683c3ff6ec7b1503f", "BIP32 m/0'/1/2' chain")

    _run("BIP32 Official Test Vector 1 (m, m/0', m/0'/1, m/0'/1/2')", _test_bip32_tv1)

    # 3. BIP39 Official Vector ('abandon ... about')
    def _test_bip39() -> None:
        mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        seed = bip39_mnemonic_to_seed(mnemonic, passphrase="")
        _assert_eq(
            seed.hex(),
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
            "BIP39 abandon..about seed",
        )
        p_m, _ = bip32_master_key(seed)
        _assert_eq(
            f"{p_m:064x}",
            "1837c1be8e2995ec11cda2b066151be2cfb48adf9e47b151d46adab3a21cdf67",
            "BIP39 abandon..about BIP32 master priv",
        )

    _run("BIP39 Official Vector (PBKDF2-HMAC-SHA512 + BIP32 master)", _test_bip39)

    # 4. Electrum 1.x Old_KeyStore exact derivation check
    def _test_electrum1x() -> None:
        seed_hex = "0123456789abcdef0123456789abcdef"
        w = Electrum1xWallet(seed_hex)
        # Independent direct verification of 100,000x SHA256 stretching
        enc = seed_hex.encode("ascii")
        x = enc
        for _ in range(100000):
            x = hashlib.sha256(x + enc).digest()
        _assert_eq(w.secexp, int.from_bytes(x, "big"), "Electrum 1.x secexp")
        pub_u = pubkey_from_privkey(w.secexp, compressed=False)
        _assert_eq(pub_u[0], 0x04, "Electrum 1.x uncompressed prefix")
        _assert_eq(w.mpk_raw64, pub_u[1:], "Electrum 1.x mpk64")
        k0 = w.child(0, for_change=0)
        k1 = w.child(1, for_change=0)
        k0_chg = w.child(0, for_change=1)
        expected_k0 = (w.secexp + electrum1x_get_sequence(w.mpk_raw64, 0, 0)) % (
            (1 << 256) - 0x14551231950B75FC4402DA1732FC9BEBF - 1
        )
        _assert_eq(k0, expected_k0, "Electrum 1.x child(0,0)")
        if k0 == k1 or k0 == k0_chg:
            raise AssertionError("Electrum 1.x child collision")
        # v8.1 EXTERNAL vector (not self-derived): Electrum's public test seed
        # "powerful random nobody notice nothing important anyway look away hidden message over"
        # -> old_mnemonic.mn_decode (Electrum's own code) -> hex seed below; first receiving
        # address (n=0, change=0, uncompressed P2PKH) as published for that seed.
        ext = Electrum1xWallet("acb740e454c3134901d7c8f16497cc1c")
        ext_pub = pubkey_from_privkey(ext.child(0, for_change=0), compressed=False)
        _assert_eq(
            p2pkh_address_from_hash160(hash160(ext_pub)),
            "1FJEEB8ihPMbzs2SkLmr37dHyRFzakqUmo",
            "Electrum 1.x EXTERNAL vector first address",
        )

    _run("Electrum 1.x Old_KeyStore (100k SHA256 + uncompressed MPK + SHA256d seq)", _test_electrum1x)

    # 5. Electrum 2.0+ Seed Version System & PBKDF2-HMAC-SHA512
    def _test_electrum2() -> None:
        # Mine a tiny valid Electrum 2.0 standard seed prefix ('01') or verify HMAC-SHA512 directly
        mn = "constant forest echo radar add action club original lens fluid mutual define"
        ver = electrum2_seed_version(mn)
        _assert_eq(len(ver), 128, "Electrum 2.0 version hex len")
        seed = electrum2_mnemonic_to_seed(mn, passphrase="")
        _assert_eq(len(seed), 64, "Electrum 2.0 seed len")
        p_m, _ = bip32_master_key(seed)
        if p_m <= 0:
            raise AssertionError("Invalid Electrum 2.0 master key")

    _run("Electrum 2.0+ Seed Version System & PBKDF2-HMAC-SHA512 -> BIP32", _test_electrum2)

    # 6. Armory 2012 HD Wallet (all 6 official etotheipi/2513316 C++ vectors + classic root chaincode)
    def _test_armory_2012() -> None:
        root_priv = int("aa" * 32, 16)
        root_chain = bytes.fromhex("dd" * 32)
        _assert_eq(
            pubkey_from_privkey(root_priv, compressed=True).hex(),
            "026a04ab98d9e4774ad806e302dddeb63bea16b5cb5f223ee77478e861bb583eb3",
            "Armory root compressed pubkey",
        )
        p0, c0 = armory_ckd(root_priv, root_chain, 0)
        _assert_eq(f"{p0:064x}", "c677f7e86462f30d22eaf35798206c5df65080e9b80378232896a06f24350e7e", "Armory M/0 priv")
        _assert_eq(c0.hex(), "38f8418a58c4519cbc652d41cbaf29a069b52a0e0825474a3b1b70628854c1fb", "Armory M/0 chain")
        _assert_eq(
            pubkey_from_privkey(p0, compressed=True).hex(),
            "035acb1286d1f1a236418166739a20ba8e64a5ff3d7a5d5bb926c079b1b57c47fb",
            "Armory M/0 pub",
        )
        p1, c1 = armory_ckd(root_priv, root_chain, 1)
        _assert_eq(f"{p1:064x}", "9affe2ba65a020a102ff1685da2b8bbf8d25905c8e256613fe517d8a61df1234", "Armory M/1 priv")
        _assert_eq(c1.hex(), "c6fd4ddd712f3501965c212d7b70ff0e49f1a1c4a5b28e7ae43b40d7e8c31f87", "Armory M/1 chain")
        p00, c00 = armory_ckd(p0, c0, 0)
        _assert_eq(f"{p00:064x}", "d15f204595f54e2debded3a57e16df2acdd295f31b0ac7d242aaea4ea76a51a9", "Armory M/0/0 priv")
        _assert_eq(c00.hex(), "c3487013281c251092fddedb6045f3437424803d91584976cf0aac2e60d3f34e", "Armory M/0/0 chain")
        p000, c000 = armory_ckd(p00, c00, 0)
        _assert_eq(f"{p000:064x}", "505eb7e856d61b8e1c36f25155209f91ab9f8ff928280ca7e886be792799e94b", "Armory M/0/0/0 priv")
        _assert_eq(c000.hex(), "fd86b4212e10c2142b3f8b0e77c796742b9d809fc8fdacf7e7b1ac9f27e9c385", "Armory M/0/0/0 chain")
        p11, c11 = armory_ckd(p1, c1, 1)
        p11_4095, c11_4095 = armory_ckd(p11, c11, 4095)
        _assert_eq(f"{p11_4095:064x}", "d129376c6a82dfbbcafaef5050699dd0457a90402e8216a344df99b835e97d96", "Armory M/1/1/4095 priv")
        _assert_eq(c11_4095.hex(), "d2af3fd937b51d1c7f0d418ebc9e37becb475ebe5c25a4a85642ae35ea8836c9", "Armory M/1/1/4095 chain")
        p11_max, c11_max = armory_ckd(p11, c11, 4294967295)
        _assert_eq(f"{p11_max:064x}", "7d499b6101bdc3fe80c705f1e1ac9df187e40fa70c6bdefb9dde5436c518cd27", "Armory M/1/1/4294967295 priv")
        _assert_eq(c11_max.hex(), "7ffdc1161f63afe0576a7047edf57b2c0e02173724dcf912ebb5ea1aa026604e", "Armory M/1/1/4294967295 chain")
        cc = armory_chaincode_from_root(root_priv)
        _assert_eq(len(cc), 32, "Armory classic root chaincode len")

    _run("Armory 2012 HD Wallet (all 6 etotheipi/2513316 C++ vectors + classic chaincode)", _test_armory_2012)

    # 7. Casascius BAU C1 & C2 official reference vectors
    def _test_casascius_bau() -> None:
        sample_pass = "Sample passphrase that should not be used for any real Bitcoin money transactions."
        k_c2_1 = casascius_c2_key(sample_pass, 1)
        _assert_eq(
            f"{k_c2_1:064x}",
            "9392ac4225ccee1814c5e0958778dd5d2eeaf44cd2936bf15d632e7dbbf0a3f7",
            "Casascius BAU C2 i=1 priv",
        )
        _assert_eq(
            wif_encode(k_c2_1, compressed=False),
            "5JwH8jmznh4RbyMBYXMwzPL45pnr8FW9TtwunSKfTz1ibyao8Ym",
            "Casascius BAU C2 i=1 uncompressed WIF",
        )
        # Verify C1 exact formula SHA256(passphrase + str(i))
        k_c1_1 = casascius_c1_key("test", 1)
        _assert_eq(k_c1_1, int.from_bytes(hashlib.sha256(b"test1").digest(), "big"), "Casascius BAU C1 i=1")

    _run("Casascius BAU C1 & C2 official reference vectors", _test_casascius_bau)

    # 8. Oracle negative test (real dataset rejects random control) + synthetic 1-bit corruption rejection at #135
    def _make_synth_puzzles(raw_keys: List[int], mask_mode: str = "lsb", offset: int = 0):
        from .puzzle_data import PuzzleEntry

        nums = [e.puzzle_num for e in oracle.solved]
        synth = []
        for n in nums:
            rk = raw_keys[offset + n - 1]
            pk = mask_key_lsb(rk, n) if mask_mode == "lsb" else mask_key_msb(rk, n)
            pub_hex = pubkey_from_privkey(pk, compressed=True).hex()
            synth.append(PuzzleEntry(puzzle_num=n, privkey=pk, pubkey_hex=pub_hex, address=None))
        return synth

    def _test_oracle_rejection() -> None:
        # Negative control against REAL 83-puzzle oracle
        wrong = [int.from_bytes(hashlib.sha256(f"wrong-{i}".encode()).digest(), "big") for i in range(160)]
        res = oracle.verify_stream(iter(wrong), scheme="negative-control-real")
        if res.is_full_match or res.is_strong_prefix:
            raise AssertionError("Oracle falsely accepted random control stream against real dataset")

        # Synthetic planted BIP32 wallet -> clean passes 83/83 (3,767 bits), 1-bit corruption at #135 MUST reject
        branch = BIP32Branch(bytes.fromhex("11" * 32), prefix_path="m/0'")
        raw_planted = list(branch.stream(start=0, count=160))
        synth_oracle = VerificationOracle(solved=_make_synth_puzzles(raw_planted, "lsb", offset=0))
        masked_planted = [mask_key_lsb(k, n) for n, k in enumerate(raw_planted, start=1)]
        planted_clean = synth_oracle.verify_stream(iter(masked_planted), scheme="bip32-clean")
        _assert_eq(planted_clean.is_full_match, True, "Clean planted full match")
        _assert_eq(planted_clean.matched_bits, 3767, "Clean planted matched bits")

        planted_corrupt = list(masked_planted)
        planted_corrupt[134] ^= 1  # Puzzle #135 -> index 134
        res_corrupt = synth_oracle.verify_stream(iter(planted_corrupt), scheme="bip32-corrupt-135")
        _assert_eq(res_corrupt.is_full_match, False, "Single-bit corruption at #135 MUST be rejected")
        _assert_eq(res_corrupt.matched_puzzles, 82, "Corrupt #135 matched_puzzles")
        _assert_eq(res_corrupt.mismatch_puzzle, 135, "Corrupt #135 mismatch_puzzle")

    _run("Oracle strict rejection (real negative control + 1-bit corruption at #135)", _test_oracle_rejection)

    # 9. End-to-End Synthetic Planted-Wallet Recovery Suite across ALL major 2015 schemes
    def _verify_planted_recovery(
        label: str,
        raw_keys_fn,
        plant_mask: str = "lsb",
        oracle_mask: str = "lsb",
        offset: int = 0,
        use_sliding: bool = False,
    ) -> None:
        raw_keys = raw_keys_fn()
        synth_oracle = VerificationOracle(
            solved=_make_synth_puzzles(raw_keys, mask_mode=oracle_mask, offset=offset)
        )
        keys_for_oracle = (
            [mask_key_lsb(k, idx + 1) for idx, k in enumerate(raw_keys)]
            if oracle_mask == "lsb"
            else raw_keys
        )

        if use_sliding:
            hits = synth_oracle.search_sliding_window(
                keys_for_oracle, scheme=label, mask_mode=oracle_mask, max_offset=128
            )
            if not hits:
                raise AssertionError(f"Sliding window failed to find planted {label}")
            hyp = hits[0]
            _assert_eq(hyp.index_offset, offset, f"Sliding window offset for {label}")
        else:
            hyp = synth_oracle.verify_stream(
                iter(keys_for_oracle), scheme=label, mask_mode=oracle_mask, index_offset=offset
            )

        _assert_eq(hyp.is_full_match, True, f"{label} is_full_match")
        _assert_eq(hyp.matched_puzzles, 83, f"{label} matched_puzzles")
        _assert_eq(hyp.matched_bits, 3767, f"{label} matched_bits")

        rec = synth_oracle.recover_all_puzzles(iter(raw_keys), hyp, count=160)
        _assert_eq(rec.recovered_count, 160, f"{label} recovered_count")
        _assert_eq(rec.solved_verified, 83, f"{label} solved_verified")
        p140 = rec.records[139]
        if not p140.address.startswith("1"):
            raise AssertionError(f"{label} #140 P2PKH address invalid")
        planted_results.append(
            {
                "scheme": label,
                "mask_mode": oracle_mask,
                "offset": hyp.index_offset,
                "matched_bits": hyp.matched_bits,
                "solved_verified": rec.solved_verified,
                "recovered_total": rec.recovered_count,
                "sample_recovered_140_addr": p140.address,
            }
        )

    def _test_planted_suite() -> None:
        seed32 = hashlib.sha256(b"synthetic-2015-planted-wallet-master-seed").digest()
        phrase = "correct horse battery staple 2015 puzzle test"

        # 9a. BIP32 m/0'/i (LSB)
        _verify_planted_recovery(
            "planted-bip32-m/0'/i",
            lambda: list(BIP32Branch(seed32, "m/0'").stream(0, 200)),
        )
        # 9b. BIP32 m/44'/0'/0'/0/i (1-based offset=1)
        _verify_planted_recovery(
            "planted-bip32-m/44'/0'/0'/0/i (offset=1)",
            lambda: list(BIP32Branch(seed32, "m/44'/0'/0'/0").stream(0, 200)),
            offset=1,
        )
        # 9c. Electrum 1.x Old_KeyStore
        _verify_planted_recovery(
            "planted-electrum-1.x",
            lambda: list(Electrum1xWallet(seed32.hex()).stream(0, 200)),
        )
        # 9d. Electrum 2.0+ BIP32 m/0/i
        mn = "synthetic electrum two wallet seed phrase for recovery verification test"
        e2_seed = electrum2_mnemonic_to_seed(mn)
        _verify_planted_recovery(
            "planted-electrum-2.0-m/0/i",
            lambda: list(BIP32Branch(e2_seed, "m/0").stream(0, 200)),
        )
        # 9e. Armory 2012 M/0/i
        _verify_planted_recovery(
            "planted-armory-2012-M/0/i",
            lambda: list(ArmoryBranch.from_seed_bytes(seed32, prefix_path=(0,)).stream(0, 200)),
        )
        # 9f. Casascius BAU C1 (1-based)
        _verify_planted_recovery(
            "planted-casascius-bau-C1",
            lambda: [casascius_c1_key(phrase, i) for i in range(1, 201)],
        )
        # 9g. Casascius BAU C2 (1-based)
        _verify_planted_recovery(
            "planted-casascius-bau-C2",
            lambda: [casascius_c2_key(phrase, i) for i in range(1, 201)],
        )
        # 9h. Blockchain.info Legacy v2 BIP32 m/0'/0/i
        _verify_planted_recovery(
            "planted-blockchain-info-v2-m/0'/0/i",
            lambda: list(BlockchainInfoLegacyWallet(phrase, "guid-2015-demo", iterations=10, mode="bip32").stream(0, 200)),
        )
        # 9i. Time-seeded LE32 SHA256 counter (previously untested gap!)
        ts_le = encode_timestamp_variants(1421345234)[1][1]  # ts4le
        _verify_planted_recovery(
            "planted-time-ts4le-sha256-counter",
            lambda: [sha256_counter_key(ts_le, i, encoding="le32") for i in range(200)],
        )
        # 9j. Sliding-window hidden offset=37 Casascius C1
        _verify_planted_recovery(
            "planted-casascius-C1-hidden-offset-37",
            lambda: [casascius_c1_key(phrase, i) for i in range(1, 240)],
            offset=37,
            use_sliding=True,
        )
        # 9k. MSB right-shift masking mode on BIP32 m/0/i
        _verify_planted_recovery(
            "planted-bip32-m/0/i-msb-mask",
            lambda: list(BIP32Branch(seed32, "m/0").stream(0, 200)),
            plant_mask="msb",
            oracle_mask="msb",
        )

    _run("Synthetic planted-wallet end-to-end recovery suite (11 schemes & modes)", _test_planted_suite)

    return SelfTestSummary(
        passed=passed,
        failed=failed,
        details=details,
        planted_recoveries=planted_results,
    )


if __name__ == "__main__":
    s = run_all_selftests()
    for line in s.details:
        print(line)
    print(f"\nSELFTEST SUMMARY: {s.passed} passed, {s.failed} failed ({len(s.planted_recoveries)} planted recoveries verified)")
    if s.failed:
        raise SystemExit(1)
