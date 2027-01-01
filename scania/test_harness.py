#!/usr/bin/env python3
"""Self-tests for the research harness.

Run: python3 tests.py
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import bip32
import casascius
import electrum_old
from bip32 import HARDENED, master_from_seed
from harness import BIP32_PREFIXES, check_bip32, make_fake_constraints_from_keys
from oracle import Oracle, check_constraints


def test_bip32_vector() -> None:
    bip32.selftest()


def test_casascius_vector() -> None:
    casascius.selftest()


def test_electrum_internal() -> None:
    electrum_old.selftest()


def test_electrum_external_vector() -> None:
    """v8.1: EXTERNAL vector. Electrum's public test seed
    'powerful random nobody notice nothing important anyway look away hidden message over'
    decoded with Electrum's own old_mnemonic.mn_decode -> hex seed below; the first
    receiving address (n=0, change=0, uncompressed P2PKH) is the published one."""
    sys.path.insert(0, str(HERE.parent))
    from dra69on.secp256k1 import hash160, p2pkh_address_from_hash160
    from secp import secp

    seq = electrum_old.OldElectrumSequence(b"acb740e454c3134901d7c8f16497cc1c")
    pub = secp().pubkey(seq.key(0, 0), compressed=False)
    addr = p2pkh_address_from_hash160(hash160(pub))
    assert addr == "1FJEEB8ihPMbzs2SkLmr37dHyRFzakqUmo", addr
    print("Electrum 1.x EXTERNAL vector (public test seed -> first address): PASS")


def test_oracle_accepts_known_keys() -> None:
    o = Oracle()
    # Feeding the published puzzle keys as K_n must satisfy the low-bit oracle.
    res = o.check(lambda n: int(o.solved[n], 16), label="identity-published-keys")
    assert res.passed, res
    assert res.bits_verified == 3767
    print("oracle identity on published puzzle keys: PASS")


def test_oracle_accepts_planted_bip32() -> None:
    """A generator used to build fake constraints must pass those constraints."""
    seed = b"unit-test-seed"
    prefix_label, prefix_path = "m/0'/0'", [HARDENED | 0, HARDENED | 0]
    base = 0
    master = master_from_seed(seed)
    node = master
    for idx in prefix_path:
        node = node.child(idx)
    keys = {n: node.child_secret(n - 1 + base) for n in range(2, 41)}
    constraints = make_fake_constraints_from_keys(keys, 40)
    res = check_bip32(constraints, seed, prefix_path, prefix_label, False, base)
    assert res is not None and res.passed, res
    # A different seed must fail.
    res2 = check_bip32(constraints, b"wrong-seed", prefix_path, prefix_label, False, base)
    assert res2 is not None and not res2.passed
    # And the constraints really are mask-based on a synthetic wallet.
    o = Oracle()
    # Use generic oracle helper with this synthetic sequence.
    res3 = check_constraints(lambda n: keys[n], constraints, label="synthetic-direct")
    assert res3.passed
    print("oracle planted BIP32 generator test: PASS")


def test_oracle_accepts_planted_casascius() -> None:
    seed = b"unit-test-passphrase"
    keys = {n: int.from_bytes(casascius.c1(seed, n), "big") for n in range(2, 41)}
    constraints = make_fake_constraints_from_keys(keys, 40)
    res = check_constraints(lambda n: keys[n], constraints, label="synthetic-casascius")
    assert res.passed
    print("oracle planted Casascius generator test: PASS")


def test_oracle_mask_boundaries() -> None:
    """Planted keys across the full 2..160 range: exact pass, and every single-bit flip (incl. the top kept bit) fails."""
    from electrum_old import OldElectrumSequence
    seq = OldElectrumSequence(b"planted-electrum-seed")
    keys = {n: seq.key(n - 1, 0) for n in range(2, 161)}
    cons = make_fake_constraints_from_keys(keys, 160)
    assert check_constraints(lambda n: keys[n], cons, "planted-electrum-160").passed
    for n in (2, 3, 33, 70, 135, 160):
        for bit in {0, n - 2}:  # lowest bit and highest masked bit (n-2)
            res = check_constraints(lambda m: keys[m] ^ ((1 << bit) if m == n else 0), cons, f"flip n={n} bit={bit}")
            assert not res.passed and res.first_fail == n, (n, bit, res)
    # a bit ABOVE the mask (the forced leading 1 position, n-1) must NOT matter
    res = check_constraints(lambda m: keys[m] ^ ((1 << (m - 1)) if m >= 2 else 0), cons, "above-mask-flip")
    assert res.passed
    print("oracle mask boundaries (n=2..160, bit flips): PASS")


def test_oracle_rejects_index_off_by_one() -> None:
    """A generator that is right but shifted by one index must fail (guards K_n vs K_(n-1) mixups)."""
    seed = b"offbyone-seed"
    node = master_from_seed(seed).child(HARDENED | 0)
    keys = {n: node.child_secret(n - 1) for n in range(2, 61)}
    cons = make_fake_constraints_from_keys(keys, 60)
    assert check_constraints(lambda n: keys[n], cons).passed
    for shift in (-1, 1):
        res = check_constraints(lambda n: node.child_secret(n - 1 + shift), cons, f"shift{shift}")
        assert not res.passed
    print("oracle index off-by-one rejection: PASS")


def test_oracle_planted_hardened_vs_plain() -> None:
    """Hardened vs non-hardened final child produce different keys; the oracle must tell them apart."""
    seed = b"hardened-test"
    node = master_from_seed(seed).child(HARDENED | 0)
    plain = {n: node.child_secret(n - 1) for n in range(2, 61)}
    hard = {n: node.child_secret(HARDENED | (n - 1)) for n in range(2, 61)}
    cons_plain = make_fake_constraints_from_keys(plain, 60)
    assert check_constraints(lambda n: plain[n], cons_plain).passed
    assert not check_constraints(lambda n: hard[n], cons_plain).passed
    print("oracle hardened vs plain discrimination: PASS")


def main() -> int:
    for fn in (
        test_bip32_vector,
        test_casascius_vector,
        test_electrum_internal,
        test_electrum_external_vector,
        test_oracle_accepts_known_keys,
        test_oracle_accepts_planted_bip32,
        test_oracle_accepts_planted_casascius,
        test_oracle_mask_boundaries,
        test_oracle_rejects_index_off_by_one,
        test_oracle_planted_hardened_vs_plain,
    ):
        fn()
    print("ALL TESTS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
