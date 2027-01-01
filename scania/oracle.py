"""Low-bit oracle for deterministic-wallet hypotheses about the Bitcoin puzzle.

Creator's stated method (saatoshi_rising, 2017):
    puzzle_key_n = 2^(n-1) | (K_n & (2^(n-1) - 1))
where K_n is the n-th key from some deterministic wallet.

Therefore every solved puzzle reveals the low n-1 bits of K_n.  A candidate
generator/seed/path is accepted only if it reproduces those low bits for every
solved puzzle in the CSV.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
FULL_CSV = ROOT / "data" / "puzzles-full-2026-11-24.csv"
LEGACY_CSV = ROOT / "data" / "puzzles-2026-11-24.csv"
DEFAULT_CSV = FULL_CSV if FULL_CSV.exists() else LEGACY_CSV


@dataclass(frozen=True)
class Constraint:
    n: int
    mask: int
    expected_low: int
    expected_key: int
    address: str
    btc_value: str


@dataclass
class CheckResult:
    label: str
    passed: bool
    first_fail: int | None
    constraints_passed: int
    bits_verified: int


class Oracle:
    def __init__(self, csv_path: Path | str = DEFAULT_CSV):
        self.csv_path = Path(csv_path)
        if not self.csv_path.exists():
            raise FileNotFoundError(
                f"Puzzle CSV missing: {self.csv_path}. "
                "Regenerate it from dra69on/puzzle_data.py (see README) or pass csv_path=..."
            )
        with self.csv_path.open(newline="", encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(f))

        self.constraints: list[Constraint] = []
        self.solved: dict[int, str] = {}
        self.unsolved_bits: list[int] = []
        for r in rows:
            n = int(r["bits"])
            pk = r["private_key"].strip().lower()
            if not pk:
                self.unsolved_bits.append(n)
                continue
            key = int(pk, 16)
            # Sanity: the published key must sit in the standard puzzle range.
            assert 1 << (n - 1) <= key < (1 << n), f"puzzle {n} key outside range"
            mask = (1 << (n - 1)) - 1
            low = key & mask
            assert key == (1 << (n - 1)) | low or n == 1
            self.solved[n] = pk
            self.constraints.append(
                Constraint(
                    n=n,
                    mask=mask,
                    expected_low=low,
                    expected_key=key,
                    address=r["address"].strip(),
                    btc_value=r["btc_value"].strip(),
                )
            )
        self.constraints.sort(key=lambda c: c.n)
        self._constraints_from_2 = [c for c in self.constraints if c.n >= 2]

    def check(self, get_key: Callable[[int], int], label: str = "") -> CheckResult:
        """Check a candidate mapping puzzle n -> source-wallet key K_n (int)."""
        return check_constraints(get_key, self._constraints_from_2, label=label)


def check_constraints(
    get_key: Callable[[int], int],
    constraints: list[Constraint],
    label: str = "",
) -> CheckResult:
    """Check a candidate mapping puzzle n -> source-wallet key K_n (int).

    Checks in ascending puzzle order and stops at the first mismatch.
    A genuine candidate must pass all ~3,767 known low bits.
    """
    passed_count = 0
    bits_verified = 0
    for c in constraints:
        if c.n < 2:
            continue
        k = get_key(c.n)
        if (k & c.mask) != c.expected_low:
            return CheckResult(
                label=label,
                passed=False,
                first_fail=c.n,
                constraints_passed=passed_count,
                bits_verified=bits_verified,
            )
        passed_count += 1
        bits_verified += c.n - 1
    return CheckResult(
        label=label,
        passed=True,
        first_fail=None,
        constraints_passed=passed_count,
        bits_verified=bits_verified,
    )



if __name__ == "__main__":
    oracle = Oracle()
    print(f"solved puzzles : {len(oracle.solved)}")
    print(f"unsolved puzzles: {len(oracle.unsolved_bits)}")
    print(
        "known low bits of source keys:",
        sum(c.n - 1 for c in oracle.constraints),
    )
    print("largest solved:", oracle.constraints[-1].n)
    print("constraints (n, known low bits):", [(c.n, c.n - 1) for c in oracle.constraints[-8:]])
