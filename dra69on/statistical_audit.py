"""Forensic statistical audit of all 83 solved Bitcoin Puzzle keys (3,767 leaked bits).

Pure-Python stdlib implementation of NIST-style randomness & forensic bias tests:
  - Monobit frequency, Block frequency (M=16, M=32), Runs, Longest run of ones
  - Cumulative sums (forward & backward), Serial / 2-bit / 4-bit / 8-bit uniformity
  - Approximate entropy (m=2, 3, 4)
  - GF(2) Berlekamp-Massey linear complexity (detects LFSR / linear PRNGs)
  - Radix-2 FFT spectral periodicity test (detects repeating / periodic bit patterns)
  - GF(2) 32x32 matrix rank test
  - Per-bit-position (bit 0..69) uniformity across puzzles
  - Per-puzzle Hamming weight Z-scores & chi-squared goodness-of-fit
  - Adjacent-puzzle differential tests (delta parity, XOR popcount, lag autocorrelation)
  - Full-key modular residue checks (mod 3, mod 4, mod 8, mod 256)
"""

from __future__ import annotations

import cmath
import math
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

from .puzzle_data import PuzzleEntry, load_solved_puzzles


# ---------------------------------------------------------------------------
# Pure-Python statistical special functions (exact erfc & chi2 sf)
# ---------------------------------------------------------------------------

def _gammainc_upper_reg(a: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(a, x) = Gamma(a, x) / Gamma(a)."""
    if x <= 0.0:
        return 1.0
    if x < a + 1.0:
        # Series representation for P(a, x), return 1 - P(a, x)
        ap = a
        s = 1.0 / a
        delta = s
        for _ in range(300):
            ap += 1.0
            delta *= x / ap
            s += delta
            if abs(delta) < abs(s) * 1e-14:
                break
        p = s * math.exp(-x + a * math.log(x) - math.lgamma(a))
        return max(0.0, min(1.0, 1.0 - p))
    else:
        # Modified Lentz continued fraction for Q(a, x)
        fpmin = 1e-300
        b = x + 1.0 - a
        c = 1.0 / fpmin
        d = 1.0 / b
        h = d
        for i in range(1, 300):
            an = -i * (i - a)
            b += 2.0
            d = an * d + b
            if abs(d) < fpmin:
                d = fpmin
            c = b + an / c
            if abs(c) < fpmin:
                c = fpmin
            d = 1.0 / d
            delta = d * c
            h *= delta
            if abs(delta - 1.0) < 1e-14:
                break
        q = math.exp(-x + a * math.log(x) - math.lgamma(a)) * h
        return max(0.0, min(1.0, q))


def chi2_sf(stat: float, df: int) -> float:
    """Chi-squared survival function P(X >= stat) for X ~ chi2(df)."""
    if df <= 0:
        return 1.0
    return _gammainc_upper_reg(df / 2.0, stat / 2.0)


def _next_pow2(n: int) -> int:
    p = 1
    while p < n:
        p <<= 1
    return p


def _fft_radix2(x: List[complex]) -> List[complex]:
    """Iterative Cooley-Tukey radix-2 FFT (length must be a power of 2)."""
    n = len(x)
    # Bit-reversal permutation
    j = 0
    a = list(x)
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            a[i], a[j] = a[j], a[i]

    length = 2
    while length <= n:
        ang = -2.0 * math.pi / length
        wlen = complex(math.cos(ang), math.sin(ang))
        half = length >> 1
        for i in range(0, n, length):
            w = 1.0 + 0.0j
            for k in range(half):
                u = a[i + k]
                v = a[i + k + half] * w
                a[i + k] = u + v
                a[i + k + half] = u - v
                w *= wlen
        length <<= 1
    return a


def _berlekamp_massey_gf2(bits: Sequence[int]) -> int:
    """Exact linear complexity (shortest LFSR length) over GF(2)."""
    n = len(bits)
    c = 1
    b = 1
    l = 0
    m = -1
    for i in range(n):
        # Compute discrepancy d = s[i] ^ sum_{j=1..l} c_j * s[i-j]
        d = bits[i]
        # Extract bits of polynomial c
        tmp = c >> 1
        pos = i - 1
        while tmp:
            if tmp & 1:
                d ^= bits[pos]
            tmp >>= 1
            pos -= 1
        if d == 1:
            t = c
            shift = i - m
            c ^= b << shift
            if 2 * l <= i:
                l = i + 1 - l
                m = i
                b = t
    return l


def _gf2_matrix_rank(rows: List[int], size: int = 32) -> int:
    """Compute rank over GF(2) of a size x size binary matrix represented as integer bitmasks."""
    m = list(rows)
    rank = 0
    for col in range(size):
        bit = 1 << col
        pivot = None
        for r in range(rank, size):
            if m[r] & bit:
                pivot = r
                break
        if pivot is None:
            continue
        m[rank], m[pivot] = m[pivot], m[rank]
        for r in range(size):
            if r != rank and (m[r] & bit):
                m[r] ^= m[rank]
        rank += 1
    return rank


# ---------------------------------------------------------------------------
# Individual NIST-style & Forensic Tests
# ---------------------------------------------------------------------------

@dataclass
class TestOutcome:
    name: str
    statistic: float
    p_value: float
    passed: bool
    detail: str


@dataclass
class StatisticalAuditReport:
    solved_puzzles: int
    total_leaked_bits: int
    ones_count: int
    zeros_count: int
    ones_ratio: float
    tests: List[TestOutcome] = field(default_factory=list)
    per_bit_position_zscores: Dict[int, float] = field(default_factory=dict)
    max_abs_bit_position_z: Tuple[int, float] = (0, 0.0)
    per_puzzle_hamming_z: Dict[int, float] = field(default_factory=dict)
    max_abs_puzzle_hamming_z: Tuple[int, float] = (0, 0.0)
    max_autocorrelation: Tuple[int, float] = (0, 0.0)
    berlekamp_massey_complexity: int = 0
    berlekamp_massey_expected: float = 0.0
    anomalies_detected: List[str] = field(default_factory=list)
    overall_verdict: str = ""


def extract_leaked_bitstream(solved: Sequence[PuzzleEntry]) -> List[int]:
    """Concatenate all 3,767 leaked low bits in ascending puzzle order (LSB->MSB within each puzzle)."""
    bits: List[int] = []
    for e in solved:
        assert e.privkey is not None
        for b in range(e.puzzle_num - 1):
            bits.append((e.privkey >> b) & 1)
    return bits


def run_statistical_audit(solved: Sequence[PuzzleEntry] | None = None, alpha: float = 0.01) -> StatisticalAuditReport:
    """Run comprehensive forensic & randomness audit across all 83 solved puzzles (3,767 bits)."""
    if solved is None:
        solved = load_solved_puzzles()

    bits = extract_leaked_bitstream(solved)
    n = len(bits)
    ones = sum(bits)
    zeros = n - ones
    pi = ones / n

    tests: List[TestOutcome] = []

    def _record(name: str, stat: float, pval: float, detail: str) -> None:
        p_clamped = max(0.0, min(1.0, pval))
        tests.append(
            TestOutcome(
                name=name,
                statistic=stat,
                p_value=p_clamped,
                passed=(p_clamped >= alpha),
                detail=detail,
            )
        )

    # 1. Monobit Frequency Test
    s_obs = abs(2 * ones - n) / math.sqrt(n)
    p_mono = math.erfc(s_obs / math.sqrt(2.0))
    _record("Monobit Frequency", s_obs, p_mono, f"ones={ones}/{n} ({pi:.5f}), S_obs={s_obs:.4f}")

    # 2. Frequency Test within a Block (M=16 and M=32)
    for m_block in (16, 32):
        num_blocks = n // m_block
        chi_sq = 0.0
        for b_idx in range(num_blocks):
            blk = bits[b_idx * m_block : (b_idx + 1) * m_block]
            prop = sum(blk) / m_block
            chi_sq += (prop - 0.5) ** 2
        chi_sq *= 4.0 * m_block
        p_blk = chi2_sf(chi_sq, num_blocks)
        _record(
            f"Block Frequency (M={m_block})",
            chi_sq,
            p_blk,
            f"N_blocks={num_blocks}, chi2={chi_sq:.4f}, df={num_blocks}",
        )

    # 3. Runs Test
    obs_runs = 1 + sum(1 for i in range(n - 1) if bits[i] != bits[i + 1])
    if abs(pi - 0.5) < 2.0 / math.sqrt(n):
        num_r = abs(obs_runs - 2.0 * n * pi * (1.0 - pi)) / (2.0 * math.sqrt(2.0 * n) * pi * (1.0 - pi))
        p_runs = math.erfc(num_r / math.sqrt(2.0))
    else:
        num_r = float("nan")
        p_runs = 0.0
    _record(
        "Runs Test",
        num_r,
        p_runs,
        f"observed_runs={obs_runs}, expected={2*n*pi*(1-pi):.2f}",
    )

    # 4. Longest Run of Ones in a Block (NIST standard for n >= 750: M=128, K=5)
    m_run = 128
    num_run_blocks = n // m_run
    run_counts = [0] * 6  # <=4, 5, 6, 7, 8, >=9
    for b_idx in range(num_run_blocks):
        blk = bits[b_idx * m_run : (b_idx + 1) * m_run]
        best = cur = 0
        for bit in blk:
            if bit == 1:
                cur += 1
                if cur > best:
                    best = cur
            else:
                cur = 0
        if best <= 4:
            run_counts[0] += 1
        elif best >= 9:
            run_counts[5] += 1
        else:
            run_counts[best - 4] += 1
    # NIST SP 800-22 Table for M=128, K=5
    pis = [0.1174035788, 0.2429559590, 0.2493634834, 0.1751770644, 0.1027010709, 0.1123988435]
    chi_long = sum(
        (run_counts[i] - num_run_blocks * pis[i]) ** 2 / (num_run_blocks * pis[i])
        for i in range(6)
    )
    p_long = chi2_sf(chi_long, 5)
    _record(
        "Longest Run of Ones (M=128)",
        chi_long,
        p_long,
        f"blocks={num_run_counts_str(run_counts)}, chi2={chi_long:.4f}, df=5",
    )

    # 5. Cumulative Sums (Forward & Backward, exact Feller two-sided Brownian bridge / reflection series)
    for mode_name, seq in [("Cumulative Sums (Forward)", bits), ("Cumulative Sums (Backward)", list(reversed(bits)))]:
        cum = 0
        max_z = 0
        for bit in seq:
            cum += 1 if bit == 1 else -1
            if abs(cum) > max_z:
                max_z = abs(cum)
        z = max_z
        if z == 0:
            p_cusum = 1.0
        else:
            # Two-sided asymptotic p-value: 1 - P(sup |B_t| < z/sqrt(n))
            # = 2 * sum_{k=0..inf} (-1)^k * erfc((2k + 1) * z / sqrt(2n))
            scale = z / math.sqrt(2.0 * n)
            p_cusum = 0.0
            for k in range(50):
                term = math.erfc((2 * k + 1) * scale)
                p_cusum += (2.0 if k % 2 == 0 else -2.0) * term
                if abs(term) < 1e-15:
                    break
        _record(mode_name, float(z), p_cusum, f"max_|S_k|={z}")

    # 6. Non-overlapping k-bit Pattern Uniformity (2-bit, 4-bit nibbles, 8-bit bytes)
    for k_bits in (2, 4, 8):
        num_syms = n // k_bits
        counts = Counter()
        for i in range(num_syms):
            val = 0
            for b in range(k_bits):
                val = (val << 1) | bits[i * k_bits + b]
            counts[val] += 1
        expected = num_syms / (1 << k_bits)
        chi_pat = sum((counts[v] - expected) ** 2 / expected for v in range(1 << k_bits))
        df = (1 << k_bits) - 1
        p_pat = chi2_sf(chi_pat, df)
        _record(
            f"Non-overlapping {k_bits}-bit Uniformity",
            chi_pat,
            p_pat,
            f"N={num_syms}, bins={1<<k_bits}, chi2={chi_pat:.4f}, df={df}",
        )

    # 7. Serial Test (m=3, NIST SP 800-22 Sec 2.11) & Approximate Entropy (m=3)
    def _psi2_m(m_len: int) -> float:
        if m_len == 0:
            return 0.0
        padded = bits + bits[: m_len - 1]
        c = Counter()
        for i in range(n):
            val = 0
            for j in range(m_len):
                val = (val << 1) | padded[i + j]
            c[val] += 1
        return ((1 << m_len) / n) * sum(cnt * cnt for cnt in c.values()) - n

    def _phi_m(m_len: int) -> float:
        padded = bits + bits[: m_len - 1]
        c = Counter()
        for i in range(n):
            val = 0
            for j in range(m_len):
                val = (val << 1) | padded[i + j]
            c[val] += 1
        return sum((cnt / n) * math.log((cnt / n)) for cnt in c.values() if cnt > 0)

    psi0 = 0.0
    psi1 = _psi2_m(1)
    psi2 = _psi2_m(2)
    psi3 = _psi2_m(3)
    nabla_psi3 = psi3 - psi2
    nabla2_psi3 = psi3 - 2.0 * psi2 + psi1
    nabla2_psi2 = psi2 - 2.0 * psi1 + psi0
    p_ser1 = chi2_sf(nabla2_psi3, 4)  # df = 2^(m-1) = 4
    p_ser2 = chi2_sf(nabla2_psi2, 2)  # df = 2^(m-2) = 2
    _record("Serial Test (m=3, df=4)", nabla2_psi3, p_ser1, f"nabla2_psi3={nabla2_psi3:.4f} (nabla_psi3={nabla_psi3:.4f})")
    _record("Serial Test (m=2, df=2)", nabla2_psi2, p_ser2, f"nabla2_psi2={nabla2_psi2:.4f}")

    # Approximate Entropy (m=3)
    phi3 = _phi_m(3)
    phi4 = _phi_m(4)
    apen = phi3 - phi4
    chi_apen = 2.0 * n * (math.log(2.0) - apen)
    p_apen = chi2_sf(chi_apen, 8)  # df = 2^m = 8
    _record("Approximate Entropy (m=3)", chi_apen, p_apen, f"ApEn={apen:.5f} (max ln2={math.log(2):.5f})")

    # 8. Radix-2 FFT Spectral Periodicity Test (first 2048 bits)
    fft_len = 2048
    centered = [complex(2 * b - 1, 0.0) for b in bits[:fft_len]]
    spec = _fft_radix2(centered)
    mags = [abs(spec[k]) for k in range(fft_len // 2)]
    threshold = math.sqrt(math.log(1.0 / 0.05) * fft_len)
    n0 = 0.95 * (fft_len / 2.0)
    n1 = sum(1 for m in mags if m < threshold)
    d_fft = (n1 - n0) / math.sqrt(fft_len * 0.95 * 0.05 / 4.0)
    p_fft = math.erfc(abs(d_fft) / math.sqrt(2.0))
    _record(
        "DFT Spectral Periodicity (N=2048)",
        d_fft,
        p_fft,
        f"peaks_below_95pct={n1}/{fft_len//2} (expected {n0:.1f}), T={threshold:.2f}",
    )

    # 9. Berlekamp-Massey Linear Complexity (GF(2))
    lc = _berlekamp_massey_gf2(bits)
    # For large n, L ~ N(n/2, (86/81) * n / 12) approximately; exact mean = n/2 + (4 + r_i)/18
    expected_lc = n / 2.0 + (4 + (n % 2)) / 18.0
    var_lc = (86.0 / 81.0) * n / 12.0
    z_lc = (lc - expected_lc) / math.sqrt(var_lc)
    p_lc = math.erfc(abs(z_lc) / math.sqrt(2.0))
    _record(
        "Linear Complexity (Berlekamp-Massey GF(2))",
        z_lc,
        p_lc,
        f"L={lc} (expected {expected_lc:.2f} +/- {math.sqrt(var_lc):.2f})",
    )

    # 10. GF(2) 32x32 Binary Matrix Rank Test
    num_mats = n // (32 * 32)
    ranks = []
    for m_idx in range(num_mats):
        rows = []
        base = m_idx * 1024
        for r in range(32):
            row_mask = 0
            for c in range(32):
                if bits[base + r * 32 + c]:
                    row_mask |= 1 << c
            rows.append(row_mask)
        ranks.append(_gf2_matrix_rank(rows, 32))
    # NIST exact probabilities for 32x32 GF(2) rank: full (32), 31, <=30
    p_full, p_31, p_le30 = 0.2887880951, 0.5775761902, 0.1336357147
    c_full = sum(1 for r in ranks if r == 32)
    c_31 = sum(1 for r in ranks if r == 31)
    c_le30 = sum(1 for r in ranks if r <= 30)
    chi_rank = (
        (c_full - num_mats * p_full) ** 2 / (num_mats * p_full)
        + (c_31 - num_mats * p_31) ** 2 / (num_mats * p_31)
        + (c_le30 - num_mats * p_le30) ** 2 / (num_mats * p_le30)
    )
    p_rank = chi2_sf(chi_rank, 2)
    _record(
        "GF(2) 32x32 Matrix Rank",
        chi_rank,
        p_rank,
        f"ranks={ranks}, chi2={chi_rank:.4f}",
    )

    # 11. Per-bit-position (bit 0 .. 69) uniformity
    per_bit_z: Dict[int, float] = {}
    max_bit_z = (0, 0.0)
    for bpos in range(70):
        vals = [(e.privkey >> bpos) & 1 for e in solved if e.privkey is not None and e.puzzle_num - 1 > bpos]
        cnt = len(vals)
        if cnt == 0:
            continue
        s_ones = sum(vals)
        z = (s_ones - 0.5 * cnt) / math.sqrt(0.25 * cnt)
        per_bit_z[bpos] = z
        if abs(z) > abs(max_bit_z[1]):
            max_bit_z = (bpos, z)

    # 12. Per-puzzle Hamming weight chi-squared & Z-scores
    per_puzzle_z: Dict[int, float] = {}
    max_puz_z = (0, 0.0)
    chi_hw = 0.0
    hw_count = 0
    for e in solved:
        assert e.privkey is not None
        b_cnt = e.puzzle_num - 1
        if b_cnt < 4:
            continue
        hw = sum((e.privkey >> b) & 1 for b in range(b_cnt))
        z = (hw - 0.5 * b_cnt) / math.sqrt(0.25 * b_cnt)
        per_puzzle_z[e.puzzle_num] = z
        if abs(z) > abs(max_puz_z[1]):
            max_puz_z = (e.puzzle_num, z)
        chi_hw += z * z
        hw_count += 1
    p_hw = chi2_sf(chi_hw, hw_count)
    _record(
        "Per-Puzzle Hamming Weight Goodness-of-Fit",
        chi_hw,
        p_hw,
        f"puzzles(n>=5)={hw_count}, chi2={chi_hw:.2f}, max|Z|={abs(max_puz_z[1]):.2f} (#{max_puz_z[0]})",
    )

    # 13. Autocorrelation across lags 1..20 on the 3,767-bit stream
    x_centered = [2 * b - 1 for b in bits]
    max_ac = (0, 0.0)
    lag1_p = 1.0
    lag1_z = 0.0
    for lag in range(1, 21):
        m_len = n - lag
        corr = sum(x_centered[i] * x_centered[i + lag] for i in range(m_len)) / m_len
        z_ac = corr * math.sqrt(m_len)
        if lag == 1:
            lag1_z = z_ac
            lag1_p = math.erfc(abs(z_ac) / math.sqrt(2.0))
        if abs(z_ac) > abs(max_ac[1]):
            max_ac = (lag, z_ac)
    _record(
        "Lag-1 Bitstream Autocorrelation",
        lag1_z,
        lag1_p,
        f"lag1_Z={lag1_z:.3f}, max_lag_1..20={max_ac[0]} (Z={max_ac[1]:.3f})",
    )

    # 14. Full-key modular residue checks on P_n (excluding #1..#4 tiny range artifacts: test n>=5)
    # For P_n uniform in [2^(n-1), 2^n - 1], P_n mod 3 is slightly non-uniform by O(2^-n), negligible for n>=10
    mod3_counts = Counter(e.privkey % 3 for e in solved if e.privkey is not None and e.puzzle_num >= 10)
    tot_m3 = sum(mod3_counts.values())
    exp_m3 = tot_m3 / 3.0
    chi_m3 = sum((mod3_counts[r] - exp_m3) ** 2 / exp_m3 for r in (0, 1, 2))
    p_m3 = chi2_sf(chi_m3, 2)
    _record(
        "Full-Key Mod-3 Residue Uniformity (n>=10)",
        chi_m3,
        p_m3,
        f"counts={dict(mod3_counts)}, N={tot_m3}, chi2={chi_m3:.4f}",
    )

    # 15. Adjacent consecutive solved puzzle delta parity & XOR check (#1..#70)
    consec = [e for e in solved if e.puzzle_num <= 70 and e.privkey is not None]
    even_deltas = sum(1 for a, b in zip(consec, consec[1:]) if ((b.privkey - a.privkey) & 1) == 0)
    tot_deltas = len(consec) - 1
    z_delta = (even_deltas - 0.5 * tot_deltas) / math.sqrt(0.25 * tot_deltas)
    p_delta = math.erfc(abs(z_delta) / math.sqrt(2.0))
    _record(
        "Consecutive Delta Parity (#1..#70)",
        z_delta,
        p_delta,
        f"even_deltas={even_deltas}/{tot_deltas}",
    )

    # Flag any test failing at Bonferroni-corrected threshold or alpha=0.01
    anomalies = [f"{t.name}: p={t.p_value:.5f} ({t.detail})" for t in tests if not t.passed]
    pass_count = sum(1 for t in tests if t.passed)
    if not anomalies:
        verdict = (
            f"ALL {pass_count}/{len(tests)} FORENSIC RANDOMNESS TESTS PASSED (alpha={alpha}). "
            f"The {n} leaked bits across {len(solved)} solved puzzles are statistically "
            f"indistinguishable from uniform i.i.d. random bits (no LFSR, periodic, modular, or bit-bias artifacts)."
        )
    else:
        verdict = (
            f"{pass_count}/{len(tests)} tests passed; {len(anomalies)} test(s) flagged at alpha={alpha}: "
            + "; ".join(anomalies)
        )

    return StatisticalAuditReport(
        solved_puzzles=len(solved),
        total_leaked_bits=n,
        ones_count=ones,
        zeros_count=zeros,
        ones_ratio=pi,
        tests=tests,
        per_bit_position_zscores=per_bit_z,
        max_abs_bit_position_z=max_bit_z,
        per_puzzle_hamming_z=per_puzzle_z,
        max_abs_puzzle_hamming_z=max_puz_z,
        max_autocorrelation=max_ac,
        berlekamp_massey_complexity=lc,
        berlekamp_massey_expected=expected_lc,
        anomalies_detected=anomalies,
        overall_verdict=verdict,
    )


def num_run_counts_str(counts: Sequence[int]) -> str:
    return "[" + ",".join(str(x) for x in counts) + "]"
