"""Automated cryptographic verification oracle for Bitcoin Puzzle wallet hypotheses.

Checks candidate (seed, scheme, path, offset, mask_mode) hypotheses against all 83 solved
puzzles (3,767 leaked low/high bits total). Any single mismatch rejects the hypothesis.
On a full 83/83 match, recovers and cryptographically verifies all 160 puzzle private keys,
compressed SEC1 pubkeys, P2PKH addresses, and WIFs, including cross-verification against
the 5 unsolved exposed pubkeys (#140, #145, #150, #155, #160).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from .generators import mask_key_lsb, mask_key_msb, mask_key_unmasked
from .puzzle_data import (
    PuzzleEntry,
    UNSOLVED_ADDRESSES,
    UNSOLVED_EXPOSED_PUBKEYS,
    load_solved_puzzles,
)
from .secp256k1 import p2pkh_address_from_pubkey, pubkey_from_privkey, wif_encode


@dataclass
class OracleResult:
    scheme: str
    mask_mode: str
    matched_puzzles: int
    total_solved_puzzles: int
    matched_bits: int
    total_leaked_bits: int
    is_full_match: bool
    is_strong_prefix: bool
    mismatch_puzzle: Optional[int] = None
    index_offset: int = 0
    index_base: int = 0
    metadata: Dict[str, object] = field(default_factory=dict)
    matched_puzzle_nums: List[int] = field(default_factory=list)


@dataclass
class RecoveredKeyRecord:
    puzzle_num: int
    was_solved: bool
    privkey_hex: str
    wif_compressed: str
    pubkey_compressed_hex: str
    address: str
    verified_ground_truth: bool


@dataclass
class RecoveryReport:
    hypothesis: OracleResult
    recovered_count: int
    solved_verified: int
    unsolved_exposed_pubkeys_verified: int
    unsolved_exposed_pubkeys_total: int
    records: List[RecoveredKeyRecord]


class VerificationOracle:
    """Fast early-abort cryptographic verification oracle over all 83 solved puzzles."""

    def __init__(
        self,
        min_prefix_puzzles: int = 10,
        partial_report_bits: int = 28,
        solved: Optional[Sequence[PuzzleEntry]] = None,
    ):
        self.is_real_dataset: bool = solved is None
        self.solved: List[PuzzleEntry] = list(solved) if solved is not None else load_solved_puzzles()
        self.solved_by_num: Dict[int, PuzzleEntry] = {e.puzzle_num: e for e in self.solved}
        self.total_solved = len(self.solved)
        self.total_leaked_bits = sum(e.puzzle_num - 1 for e in self.solved)

        # Progressive early-abort order: ascending leaked bits (#2, #3, #4, ..., #135; skip #1 which leaks 0 bits)
        self.ordered_checks: List[Tuple[int, int, int, int]] = []
        # Tuple: (puzzle_num, leaked_bits, mask_bits, target_val)
        for e in self.solved:
            assert e.privkey is not None
            bits = e.puzzle_num - 1
            if bits <= 0:
                continue
            mask = (1 << bits) - 1
            self.ordered_checks.append((e.puzzle_num, bits, mask, e.privkey & mask))

        # Fast anchor puzzle for O(M) sliding-window scanning (puzzle #15: 14 bits)
        self.anchor_puzzle_num = 15
        self.anchor_offset_in_stream = 14
        self.anchor_mask = (1 << 14) - 1
        assert self.solved_by_num[15].privkey is not None
        self.anchor_lsb_target = self.solved_by_num[15].privkey & self.anchor_mask
        # MSB mode: raw key TOP bits must equal solved key LOW bits (v7 fix:
        # was privkey >> 242 == 0, which made MSB sliding search dead)
        self.anchor_msb_target = self.solved_by_num[15].privkey & self.anchor_mask

        self.min_prefix_puzzles = min_prefix_puzzles
        self.partial_report_bits = partial_report_bits

    def _extract_bits(self, raw_key: int, puzzle_num: int, mask_mode: str) -> int:
        bits = puzzle_num - 1
        if mask_mode == "lsb":
            return raw_key & ((1 << bits) - 1)
        if mask_mode == "msb":
            return raw_key >> (256 - bits)
        if mask_mode == "full":
            return raw_key
        raise ValueError(f"Unsupported mask_mode: {mask_mode}")

    def _target_bits(self, puzzle_num: int, mask_mode: str) -> int:
        entry = self.solved_by_num[puzzle_num]
        assert entry.privkey is not None
        bits = puzzle_num - 1
        if mask_mode in ("lsb", "msb"):
            return entry.privkey & ((1 << bits) - 1)
        if mask_mode == "full":
            return entry.privkey
        raise ValueError(f"Unsupported mask_mode: {mask_mode}")

    def verify_stream(
        self,
        key_stream: Iterator[int],
        scheme: str,
        mask_mode: str = "lsb",
        index_offset: int = 0,
        index_base: int = 0,
        index_step: int = 1,
        metadata: Optional[Dict[str, object]] = None,
        strict_prefix: bool = True,
    ) -> OracleResult:
        """Verify a sequential key stream against all 83 solved puzzles.

        key_stream yields keys K[index_base], K[index_base + 1], ...
        Puzzle #n maps to K[index_offset + (n - 1) * index_step].

        When strict_prefix=True (default), rejects immediately if any of the first
        `min_prefix_puzzles` (#2..#11 = 55 bits) fails, giving ~2.0 derivations/candidate
        on non-matching inputs while still verifying all 83 puzzles (3,767 bits) on any
        candidate that clears the 55-bit prefix.
        """
        meta = dict(metadata or {})
        if index_offset < 0:
            return OracleResult(
                scheme=scheme,
                mask_mode=mask_mode,
                matched_puzzles=0,
                total_solved_puzzles=self.total_solved,
                matched_bits=0,
                total_leaked_bits=self.total_leaked_bits,
                is_full_match=False,
                is_strong_prefix=False,
                mismatch_puzzle=1,
                index_offset=index_offset,
                index_base=index_base,
                metadata=meta,
            )

        needed_steps: List[Tuple[int, int, int, int]] = []
        for puzzle_num, bits, _mask, target in self.ordered_checks:
            step = (index_offset - index_base) + (puzzle_num - 1) * index_step
            if step < 0:
                return OracleResult(
                    scheme=scheme,
                    mask_mode=mask_mode,
                    matched_puzzles=0,
                    total_solved_puzzles=self.total_solved,
                    matched_bits=0,
                    total_leaked_bits=self.total_leaked_bits,
                    is_full_match=False,
                    is_strong_prefix=False,
                    mismatch_puzzle=puzzle_num,
                    index_offset=index_offset,
                    index_base=index_base,
                    metadata=meta,
                )
            needed_steps.append((puzzle_num, bits, target, step))

        current_step = -1  # v7: stream position; was index_base-1 (off-by-base when index_base!=0)
        last_key = 0

        matched_puzzles = 1 if mask_mode in ("lsb", "msb") else 0
        matched_bits = 0
        matched_nums: List[int] = [1] if matched_puzzles == 1 else []
        first_mismatch_puzzle: Optional[int] = None
        checked_nontrivial = 0
        prefix_failed = False

        for puzzle_num, bits, target, step in needed_steps:
            while current_step < step:
                try:
                    last_key = next(key_stream)
                except StopIteration:
                    if first_mismatch_puzzle is None:
                        first_mismatch_puzzle = puzzle_num
                    return OracleResult(
                        scheme=scheme,
                        mask_mode=mask_mode,
                        matched_puzzles=matched_puzzles,
                        total_solved_puzzles=self.total_solved,
                        matched_bits=matched_bits,
                        total_leaked_bits=self.total_leaked_bits,
                        is_full_match=False,
                        is_strong_prefix=(matched_bits >= self.partial_report_bits),
                        mismatch_puzzle=first_mismatch_puzzle,
                        index_offset=index_offset,
                        index_base=index_base,
                        metadata=meta,
                        matched_puzzle_nums=matched_nums,
                    )
                current_step += 1

            if mask_mode == "lsb":
                val = last_key & ((1 << bits) - 1)
            elif mask_mode == "msb":
                val = last_key >> (256 - bits)
            elif mask_mode == "full":
                val = last_key
            else:
                raise ValueError(f"Unsupported mask_mode: {mask_mode}")

            checked_nontrivial += 1
            if val == target:
                matched_puzzles += 1
                matched_bits += bits
                matched_nums.append(puzzle_num)
            else:
                if first_mismatch_puzzle is None:
                    first_mismatch_puzzle = puzzle_num
                if strict_prefix and checked_nontrivial <= self.min_prefix_puzzles:
                    prefix_failed = True
                    break

        is_full = (not prefix_failed) and (matched_puzzles == self.total_solved) and (matched_bits == self.total_leaked_bits)
        is_strong = (not prefix_failed) and (matched_bits >= self.partial_report_bits)
        return OracleResult(
            scheme=scheme,
            mask_mode=mask_mode,
            matched_puzzles=matched_puzzles,
            total_solved_puzzles=self.total_solved,
            matched_bits=matched_bits,
            total_leaked_bits=self.total_leaked_bits,
            is_full_match=is_full,
            is_strong_prefix=is_strong,
            mismatch_puzzle=first_mismatch_puzzle,
            index_offset=index_offset,
            index_base=index_base,
            metadata=meta,
            matched_puzzle_nums=matched_nums,
        )

    def fast_screen_8_puzzles(
        self,
        derive_fn: Callable[[int], int],
        mask_mode: str = "lsb",
        index_offset: int = 0,
    ) -> Tuple[bool, int, int]:
        """Fast screening filter over the first 8 non-trivial puzzles (#2..#9 = 36 bits, p = 2^-36).

        Returns (passed_all_8, matched_count, matched_bits).
        Any candidate returning True MUST be passed to verify_stream() to verify all 83 puzzles.
        """
        matched = 0
        bits_acc = 0
        # First 8 checks: #2 (1b), #3 (2b), #4 (3b), #5 (4b), #6 (5b), #7 (6b), #8 (7b), #9 (8b) -> 36 bits
        for puzzle_num, bits, mask, target in self.ordered_checks[:8]:
            k = derive_fn(index_offset + puzzle_num - 1)
            val = (k & mask) if mask_mode == "lsb" else (k >> (256 - bits))
            if val != target:
                return False, matched, bits_acc
            matched += 1
            bits_acc += bits
        return True, matched, bits_acc

    def search_sliding_window(
        self,
        keys: Sequence[int],
        scheme: str,
        mask_mode: str = "lsb",
        max_offset: Optional[int] = None,
        metadata: Optional[Dict[str, object]] = None,
    ) -> List[OracleResult]:
        """Search all consecutive offsets in `keys` using an O(M) anchor index.

        Checks if puzzles #1..#83 appear at ANY offset `off` in `0 .. max_offset`
        where puzzle #15 corresponds to `keys[off + 14]`.
        """
        meta = dict(metadata or {})
        limit = max_offset if max_offset is not None else max(0, len(keys) - 15)
        limit = min(limit, len(keys) - 15)
        if limit < 0:
            return []

        hits: List[OracleResult] = []
        target_anchor = self.anchor_lsb_target if mask_mode == "lsb" else self.anchor_msb_target
        anchor_mask = self.anchor_mask

        for off in range(limit + 1):
            k15 = keys[off + 14]
            val15 = (k15 & anchor_mask) if mask_mode == "lsb" else (k15 >> (256 - 14))
            if val15 != target_anchor:
                continue
            # Also quick-check #14 (13 bits) & #16 (15 bits) before full stream scan
            if off + 13 < len(keys):
                k14 = keys[off + 13]
                val14 = (k14 & ((1 << 13) - 1)) if mask_mode == "lsb" else (k14 >> (256 - 13))
                if val14 != (self.solved_by_num[14].privkey & ((1 << 13) - 1)):  # low-bit target in both modes (v7)
                    continue
            if off + 15 < len(keys):
                k16 = keys[off + 15]
                val16 = (k16 & ((1 << 15) - 1)) if mask_mode == "lsb" else (k16 >> (256 - 15))
                if val16 != (self.solved_by_num[16].privkey & ((1 << 15) - 1)):  # low-bit target in both modes (v7)
                    continue

            res = self.verify_stream(
                iter(keys),
                scheme=scheme,
                mask_mode=mask_mode,
                index_offset=off,
                index_base=0,
                metadata={**meta, "sliding_offset": off},
            )
            if res.is_full_match or res.is_strong_prefix:
                hits.append(res)
        return hits

    def recover_all_puzzles(
        self,
        key_stream: Iterator[int],
        hypothesis: OracleResult,
        count: int = 160,
        start_index: int = 0,
    ) -> RecoveryReport:
        """Recover & cryptographically verify all 160 puzzle keys from a confirmed hypothesis."""
        assert hypothesis.is_full_match, "Refusing key recovery on unverified hypothesis"
        off = hypothesis.index_offset - start_index
        raw_keys = list(key_stream)
        if len(raw_keys) < off + count:
            raise ValueError(f"Key stream too short: need {off + count}, got {len(raw_keys)}")

        mask_fn = {
            "lsb": mask_key_lsb,
            "msb": mask_key_msb,
            "full": mask_key_unmasked,
        }[hypothesis.mask_mode]

        records: List[RecoveredKeyRecord] = []
        solved_verified = 0
        exposed_verified = 0

        for n in range(1, count + 1):
            raw_k = raw_keys[off + n - 1]
            p_n = mask_fn(raw_k, n)
            pub = pubkey_from_privkey(p_n, compressed=True)
            pub_hex = pub.hex()
            addr = p2pkh_address_from_pubkey(pub)
            wif = wif_encode(p_n, compressed=True)

            if n in self.solved_by_num:
                gt = self.solved_by_num[n]
                ok = (
                    gt.privkey == p_n
                    and (gt.pubkey_hex is None or gt.pubkey_hex == pub_hex)
                    and (gt.address is None or gt.address == addr)
                )
                if not ok:
                    raise AssertionError(f"Recovered key mismatch on solved puzzle #{n}")
                solved_verified += 1
                was_solved = True
            else:
                ok = True
                if self.is_real_dataset and n in UNSOLVED_EXPOSED_PUBKEYS:
                    if UNSOLVED_EXPOSED_PUBKEYS[n] != pub_hex:
                        raise AssertionError(
                            f"Recovered key failed exposed pubkey check on puzzle #{n}"
                        )
                    exposed_verified += 1
                if self.is_real_dataset and n in UNSOLVED_ADDRESSES:
                    if UNSOLVED_ADDRESSES[n] != addr:
                        raise AssertionError(
                            f"Recovered key failed target address check on puzzle #{n}"
                        )
                was_solved = False

            records.append(
                RecoveredKeyRecord(
                    puzzle_num=n,
                    was_solved=was_solved,
                    privkey_hex=f"{p_n:064x}",
                    wif_compressed=wif,
                    pubkey_compressed_hex=pub_hex,
                    address=addr,
                    verified_ground_truth=ok,
                )
            )

        return RecoveryReport(
            hypothesis=hypothesis,
            recovered_count=len(records),
            solved_verified=solved_verified,
            unsolved_exposed_pubkeys_verified=exposed_verified,
            unsolved_exposed_pubkeys_total=len(UNSOLVED_EXPOSED_PUBKEYS),
            records=records,
        )


def bits_false_positive_probability(matched_bits: int) -> float:
    """Exact probability 2^(-matched_bits) of random bit-prefix coincidence."""
    if matched_bits <= 0:
        return 1.0
    if matched_bits > 1024:
        return 0.0
    return math.ldexp(1.0, -matched_bits)
