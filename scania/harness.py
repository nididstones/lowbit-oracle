#!/usr/bin/env python3
"""Test deterministic-wallet hypotheses against the Bitcoin puzzle low-bit oracle.

For every candidate seed we try:
  * BIP32 with common pre-2015/2015-era derivation-path shapes,
  * old Electrum 1.x deterministic derivation (external/change chains),
  * Casascius BAU C1/C2 bulk generation,
  * several generic SHA-256/HMAC counter and hash-chain schemes.

A candidate is accepted only if it reproduces the known low n-1 bits of the
source-wallet key K_n for every solved puzzle n (3,767 bits across 83 puzzles).
"""

from __future__ import annotations

import argparse
import os
import hashlib
import heapq
import json
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from bip32 import HARDENED, BIP32Node, master_from_seed
from casascius import c1 as cas_c1, c2 as cas_c2
from custom_schemes import check_chain, check_hash_chain
from electrum_old import OldElectrumSequence
from oracle import CheckResult, Constraint, Oracle
from seeds import curated_seeds, small_int_seeds

RESEARCH_DIR = Path(__file__).resolve().parent


def seed_id(seed: bytes) -> str:
    """v7: identity label without leaking seed material."""
    return "sha256:" + hashlib.sha256(seed).hexdigest()[:16]

# prefix path (not including the final varying child index)
BIP32_PREFIXES: list[tuple[str, list[int]]] = [
    ("m", []),
    ("m/0'", [HARDENED | 0]),
    ("m/0'/0'", [HARDENED | 0, HARDENED | 0]),
    ("m/0'/1'", [HARDENED | 0, HARDENED | 1]),
    ("m/0'/1", [HARDENED | 0, 1]),
    ("m/0'/0", [HARDENED | 0, 0]),
    ("m/44'/0'/0'", [HARDENED | 44, HARDENED | 0, HARDENED | 0]),
    ("m/44'/0'/0'/0", [HARDENED | 44, HARDENED | 0, HARDENED | 0, 0]),
    ("m/44'/0'/0'/1", [HARDENED | 44, HARDENED | 0, HARDENED | 0, 1]),
    ("m/0'/0'/0'", [HARDENED | 0, HARDENED | 0, HARDENED | 0]),
]


class Stats:
    def __init__(self, report_size: int = 25):
        self.checks = 0
        self.passed = 0
        self.families: Counter[str] = Counter()
        self.family_checks: Counter[str] = Counter()
        self.report_size = report_size
        self._near: list[tuple[int, int, int, str]] = []
        self.hits: list[dict] = []

    def record(self, res: CheckResult, family: str) -> None:
        self.checks += 1
        self.family_checks[family] += 1
        if res.passed:
            self.passed += 1
            self.families[family] += 1
            self.hits.append(
                {
                    "family": family,
                    "label": res.label,
                    "constraints_passed": res.constraints_passed,
                    "bits_verified": res.bits_verified,
                }
            )
            print(f"\n*** ORACLE PASS *** {res.label} ({family})")
            return
        if res.first_fail is None:
            return
        item = (res.first_fail, res.bits_verified, res.constraints_passed, f"{family} | {res.label}")
        if len(self._near) < self.report_size:
            heapq.heappush(self._near, item)
        elif item > self._near[0]:
            heapq.heapreplace(self._near, item)

    def near_misses(self) -> list[dict]:
        out = []
        for first_fail, bits, count, label in sorted(self._near, reverse=True):
            out.append(
                {
                    "label": label,
                    "first_fail_n": first_fail,
                    "constraints_passed": count,
                    "bits_verified": bits,
                }
            )
        return out


def make_fake_constraints_from_keys(keys: dict[int, int], max_n: int) -> list[Constraint]:
    """For unit tests: build constraints from a generator's own masked keys."""
    out = []
    for n in range(2, max_n + 1):
        k = keys[n]
        mask = (1 << (n - 1)) - 1
        low = k & mask
        puzzle_key = (1 << (n - 1)) | low
        out.append(
            Constraint(
                n=n,
                mask=mask,
                expected_low=low,
                expected_key=puzzle_key,
                address="test",
                btc_value="0",
            )
        )
    return out


def check_bip32_node(
    node: BIP32Node,
    constraints: list[Constraint],
    prefix_label: str,
    final_hardened: bool,
    base: int,
    seed_label: str = "",
) -> CheckResult:
    """Test one BIP32 path shape using an already-derived parent node."""
    passed = 0
    bits = 0
    for c in constraints:
        if c.n < 2:
            continue
        idx = c.n - 1 + base
        if final_hardened:
            idx |= HARDENED
        try:
            k = node.child_secret(idx)
        except ValueError:
            child_repr = f"i{'(hard)' if final_hardened else ''}:base{base}"
            return CheckResult(
                label=f"bip32:seed={seed_label}:{prefix_label}/{child_repr}" if seed_label else f"bip32:{prefix_label}/{child_repr}",
                passed=False,
                first_fail=c.n,
                constraints_passed=passed,
                bits_verified=bits,
            )
        if (k & c.mask) != c.expected_low:
            child_repr = f"i{'(hard)' if final_hardened else ''}:base{base}"
            return CheckResult(
                label=f"bip32:seed={seed_label}:{prefix_label}/{child_repr}" if seed_label else f"bip32:{prefix_label}/{child_repr}",
                passed=False,
                first_fail=c.n,
                constraints_passed=passed,
                bits_verified=bits,
            )
        passed += 1
        bits += c.n - 1
    child_repr = f"i{'(hard)' if final_hardened else ''}:base{base}"
    return CheckResult(
        label=f"bip32:seed={seed_label}:{prefix_label}/{child_repr}" if seed_label else f"bip32:{prefix_label}/{child_repr}",
        passed=True,
        first_fail=None,
        constraints_passed=passed,
        bits_verified=bits,
    )


def check_bip32(
    oracle_or_constraints,
    seed: bytes,
    prefix_path: list[int],
    prefix_label: str,
    final_hardened: bool,
    base: int,
) -> CheckResult | None:
    """Derive a parent node for (seed, prefix) and test one path shape."""
    constraints = (
        oracle_or_constraints._constraints_from_2
        if isinstance(oracle_or_constraints, Oracle)
        else oracle_or_constraints
    )
    try:
        node: BIP32Node = master_from_seed(seed)
        for idx in prefix_path:
            node = node.child(idx)
    except ValueError:
        return None
    return check_bip32_node(node, constraints, prefix_label, final_hardened, base, seed_label=seed_id(seed))


def run_bip32_for_seed(seed: bytes, oracle: Oracle, stats: Stats) -> None:
    try:
        master = master_from_seed(seed)
    except ValueError:
        return
    for prefix_label, prefix_path in BIP32_PREFIXES:
        try:
            node = master
            for idx in prefix_path:
                node = node.child(idx)
        except ValueError:
            continue
        for final_hardened in (False, True):
            for base in (0, 1):
                res = check_bip32_node(
                    node, oracle._constraints_from_2, prefix_label, final_hardened, base,
                    seed_label=seed_id(seed),
                )
                stats.record(res, "bip32")


def run_casascius_for_seed(seed: bytes, oracle: Oracle, stats: Stats) -> None:
    for fname, fn in (("C1", cas_c1), ("C2", cas_c2)):
        for base in (0, 1):
            def get_key(n: int, f=fn, b=base) -> int:
                return int.from_bytes(f(seed, n + b), "big")

            res = oracle.check(get_key, label=f"casascius:{fname}:seed={seed_id(seed)}:base={base}")
            stats.record(res, f"casascius_{fname}")


def run_custom_for_seed(seed: bytes, oracle: Oracle, stats: Stats) -> None:
    for res in check_chain(seed, oracle, label_prefix=f"custom({seed_id(seed)}):"):
        stats.record(res, "custom_counter")
    for res in check_hash_chain(seed, oracle, label_prefix=f"custom({seed_id(seed)}):"):
        stats.record(res, "custom_hashchain")


def run_electrum_for_seed(seed: bytes, oracle: Oracle, stats: Stats) -> None:
    try:
        seq = OldElectrumSequence(seed)
    except Exception:
        return
    for for_change in (0, 1):
        for base in (0, 1):
            def get_key(n: int, b=base, ch=for_change, s=seq) -> int:
                return s.key(n - 1 + b, ch)

            res = oracle.check(
                get_key,
                label=f"electrum1:seed={seed_id(seed)}:change={for_change}:base={base}",
            )
            stats.record(res, "electrum_old")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=RESEARCH_DIR.parent / "private" / "scania-results.json")
    ap.add_argument("--small-ints", type=int, default=0,
                    help="also test seeds 0..N-1 in ascii and u32be forms (fast families)")
    ap.add_argument("--skip-electrum", action="store_true")
    ap.add_argument("--skip-bip32", action="store_true")
    ap.add_argument("--seed-file", type=Path, help="extra passphrase lines (UTF-8)")
    ap.add_argument("--limit", type=int, default=0, help="limit curated seeds (debug)")
    args = ap.parse_args()

    t_start = time.time()
    oracle = Oracle()
    stats = Stats()

    seeds = curated_seeds()
    if args.seed_file:
        from seeds import Seed

        extra: list[Seed] = []
        for i, line in enumerate(args.seed_file.read_text(encoding="utf-8", errors="replace").splitlines()):
            if line and not line.startswith("#"):
                extra.append(Seed(f"file:{i}:{seed_id(line.encode("utf-8"))}", line.encode("utf-8"), curated=False))
        seeds.extend(extra)
    if args.limit:
        seeds = seeds[: args.limit]

    print(f"oracle: {len(oracle.solved)} solved, {sum(c.n - 1 for c in oracle.constraints)} known low bits")
    print(f"seed candidates: {len(seeds)}")

    n_curated = len(seeds)
    t0 = time.time()
    for i, s in enumerate(seeds, 1):
        if not args.skip_bip32:
            run_bip32_for_seed(s.data, oracle, stats)
        run_casascius_for_seed(s.data, oracle, stats)
        run_custom_for_seed(s.data, oracle, stats)
        if not args.skip_electrum and s.curated:
            run_electrum_for_seed(s.data, oracle, stats)
        step = 25 if len(seeds) <= 1000 else 500
        if i % step == 0 or i == len(seeds):
            print(f"  seed {i}/{len(seeds)}  checks={stats.checks}  elapsed={time.time()-t0:.1f}s")
            sys.stdout.flush()

    n_small = 0
    if args.small_ints > 0:
        print(f"small-int seeds: 0..{args.small_ints - 1} (ascii + u32be)")
        t0 = time.time()
        for i, s in enumerate(small_int_seeds(args.small_ints), 1):
            if not args.skip_bip32:
                run_bip32_for_seed(s.data, oracle, stats)
            run_casascius_for_seed(s.data, oracle, stats)
            run_custom_for_seed(s.data, oracle, stats)
            n_small += 1
            if i % 100 == 0:
                print(f"  small-int {i}/{args.small_ints*2}  checks={stats.checks}  elapsed={time.time()-t0:.1f}s")
                sys.stdout.flush()

    elapsed = time.time() - t_start
    near = stats.near_misses()
    result = {
        "schema": "lobster-lottery-wallet-hypothesis-v1",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "oracle": {
            "solved_puzzles": len(oracle.solved),
            "unsolved_puzzles": len(oracle.unsolved_bits),
            "known_low_bits": sum(c.n - 1 for c in oracle.constraints),
            "largest_solved_bits": max(oracle.solved),
        },
        "seeds": {"curated": n_curated, "small_int": n_small, "seed_file": bool(args.seed_file)},
        "checks_run": stats.checks,
        "checks_by_family": dict(stats.family_checks),
        "oracle_passes": stats.passed,
        "hits": stats.hits,
        "near_misses": near,
        "elapsed_seconds": round(elapsed, 2),
    }
    _parent_existed = args.out.parent.exists()  # v7 output safety
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if not _parent_existed or args.out.parent.name == "private":
        try: os.chmod(args.out.parent, 0o700)
        except OSError: pass
    _flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    _fd = os.open(args.out, _flags, 0o600)
    with os.fdopen(_fd, "w", encoding="utf-8") as _f:
        os.fchmod(_f.fileno(), 0o600)
        _f.write(json.dumps(result, indent=2) + "\n")

    print("\n===== HARNESS SUMMARY =====")
    print(f"checks run      : {stats.checks}")
    print(f"oracle passes   : {stats.passed}")
    print(f"elapsed         : {elapsed:.1f}s")
    print("checks by family:", dict(stats.family_checks))
    if stats.passed:
        print("RESULT: candidate(s) matched ALL known low bits -- inspect hits!")
    else:
        print("RESULT: no candidate matched all constraints (as expected for random hypotheses)")
    print("best near misses:")
    for item in near[:8]:
        print(
            f"  first fail at puzzle {item['first_fail_n']:3d} "
            f"({item['bits_verified']:3d} bits verified)  {item['label']}"
        )
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
