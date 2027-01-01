"""Command-line interface for the Bitcoin Puzzle deterministic wallet research harness."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import List, Optional

from .census import PRE_2015_GENERATOR_CENSUS
from .puzzle_data import verify_dataset
from .report import build_json_artifact, render_dashboard_html, render_markdown_report
from .scanner import FullScanReport, run_full_scan
from .selftest import run_all_selftests
from .statistical_audit import run_statistical_audit


def _nice() -> None:
    try:
        os.nice(10)
    except OSError:
        pass


def _write_private(path: Path, text: str) -> None:
    # v7: never chmod an arbitrary existing parent; only a newly created
    # dir or a dir literally named private/. O_NOFOLLOW + fchmod before write.
    parent_existed = path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    if not parent_existed or path.parent.name == "private":
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(text)


def _cmd_verify_data(_args: argparse.Namespace) -> int:
    res = verify_dataset()
    print("GROUND-TRUTH ECC DATASET VERIFICATION: PASS")
    for k, v in res.items():
        print(f"  {k}: {v}")
    return 0


def _cmd_selftest(_args: argparse.Namespace) -> int:
    res = run_all_selftests()
    for line in res.details:
        print(line)
    print(f"\nSELFTEST: {res.passed} passed, {res.failed} failed ({len(res.planted_recoveries)} planted recoveries verified)")
    return 1 if res.failed else 0


def _cmd_audit(args: argparse.Namespace) -> int:
    rep = run_statistical_audit(alpha=args.alpha)
    print(f"STATISTICAL AUDIT ({rep.solved_puzzles} solved puzzles, {rep.total_leaked_bits} leaked bits):")
    print(f"  1-bits: {rep.ones_count}/{rep.total_leaked_bits} ({rep.ones_ratio:.5f}), 0-bits: {rep.zeros_count}")
    print(f"  Berlekamp-Massey GF(2) L={rep.berlekamp_massey_complexity} (expected {rep.berlekamp_massey_expected:.2f})")
    print(f"  Max |Z| bit pos: b{rep.max_abs_bit_position_z[0]} (Z={rep.max_abs_bit_position_z[1]:+.3f})")
    print(f"  Max |Z| puzzle HW: #{rep.max_abs_puzzle_hamming_z[0]} (Z={rep.max_abs_puzzle_hamming_z[1]:+.3f})")
    print()
    for t in rep.tests:
        badge = "PASS" if t.passed else "FLAG"
        print(f"  [{badge}] {t.name:46s} stat={t.statistic:8.4f}  p={t.p_value:.5f}  | {t.detail}")
    print("\nVERDICT:", rep.overall_verdict)
    return 0


def _cmd_census(_args: argparse.Namespace) -> int:
    print(f"PRE-2015 BITCOIN KEY & WALLET GENERATOR CENSUS ({len(PRE_2015_GENERATOR_CENSUS)} entries):\n")
    for g in PRE_2015_GENERATOR_CENSUS:
        print(f"[{g.code}] {g.name}")
        print(f"     Active: {g.active_window} | Class: {g.determinism_class} | Status: {g.harness_status}")
        print(f"     KDF:    {g.key_derivation_summary}")
        print(f"     Notes:  {g.notes}\n")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    _nice()
    report = run_full_scan(
        max_weak_seed=args.weak_seeds,
        time_half_window_sec=args.time_window,
        workers=1,
    )
    print(f"AUTOMATED HYPOTHESIS SCAN COMPLETE ({report.total_elapsed_sec:.2f}s):")
    print(f"  Total candidates tested: {report.total_candidates_tested:,}")
    print(f"  Full 83/83 matches:      {report.total_full_matches}")
    print(f"  Strong leads (>=28b):    {report.total_strong_hits}")
    for tr in report.tracks:
        print(
            f"  - {tr.track_id} ({tr.name}): {tr.candidates_tested:,} candidates "
            f"in {tr.elapsed_sec:.2f}s | full={tr.full_matches} | strong={tr.strong_prefix_hits}"
        )
    if args.output_json:
        _write_private(Path(args.output_json), json.dumps({"total_candidates_tested": report.total_candidates_tested, "tracks": [tr.__dict__ for tr in report.tracks]}, indent=2))
        print(f"  Saved scan summary to {args.output_json}")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    _nice()
    dataset_res = verify_dataset()
    selftest_res = run_all_selftests()
    if selftest_res.failed:
        print("ERROR: Selftest failed; refusing to generate report.")
        return 1
    audit_res = run_statistical_audit()
    scan_res = run_full_scan(
        max_weak_seed=args.weak_seeds,
        time_half_window_sec=args.time_window,
        workers=1,
    )

    out_dir = Path(args.out_dir)
    _existed = out_dir.exists()
    out_dir.mkdir(parents=True, exist_ok=True)
    if not _existed or out_dir.name == "private":  # v7: no arbitrary chmod
        os.chmod(out_dir, 0o700)

    json_path = out_dir / "scan_results.json"
    md_path = out_dir / "REPORT.md"
    html_path = out_dir / "dashboard.html"

    payload = build_json_artifact(dataset_res, selftest_res, audit_res, scan_res)
    _write_private(json_path, json.dumps(payload, indent=2) + "\n")
    _write_private(md_path, render_markdown_report(dataset_res, selftest_res, audit_res, scan_res))
    _write_private(html_path, render_dashboard_html(dataset_res, selftest_res, audit_res, scan_res))

    print("REPORT ARTIFACTS GENERATED:")
    print(f"  - {md_path} ({md_path.stat().st_size:,} bytes)")
    print(f"  - {html_path} ({html_path.stat().st_size:,} bytes)")
    print(f"  - {json_path} ({json_path.stat().st_size:,} bytes)")
    print(
        f"Summary: {scan_res.total_candidates_tested:,} hypotheses scanned in {scan_res.total_elapsed_sec:.2f}s "
        f"| full_matches={scan_res.total_full_matches} | strong_hits={scan_res.total_strong_hits}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="puzzle_harness",
        description="2015 Bitcoin Puzzle deterministic wallet hypothesis & verification harness.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ver = sub.add_parser("verify-data", help="Cryptographically verify all 83 solved keys & 5 exposed pubkeys via secp256k1.")
    p_ver.set_defaults(func=_cmd_verify_data)

    p_st = sub.add_parser("selftest", help="Run specification vector tests and 11 planted-wallet end-to-end recoveries.")
    p_st.set_defaults(func=_cmd_selftest)

    p_aud = sub.add_parser("audit", help="Run 20-test forensic statistical audit across all 3,767 leaked bits.")
    p_aud.add_argument("--alpha", type=float, default=0.01, help="Significance threshold (default: 0.01)")
    p_aud.set_defaults(func=_cmd_audit)

    p_cen = sub.add_parser("census", help="Print the pre-2015 Bitcoin generator census (G01-G18).")
    p_cen.set_defaults(func=_cmd_census)

    p_sc = sub.add_parser("scan", help="Run multi-track hypothesis scan (Phrases, Weak Seeds, Time-Seeded PRNG gaps).")
    p_sc.add_argument("--weak-seeds", type=int, default=20000, help="Integer seed sweep upper bound (default: 20000)")
    p_sc.add_argument("--time-window", type=int, default=86400, help="Half-window seconds around funding/puzzle TX (default: 86400 = ±24h)")
    p_sc.add_argument("--workers", type=int, default=1, help="Worker processes (hard-capped at 1 to protect #140 solver)")
    p_sc.add_argument("--output-json", type=str, default="", help="Optional path to save scan JSON")
    p_sc.set_defaults(func=_cmd_scan)

    p_rep = sub.add_parser("report", help="Run selftest + audit + scan and write REPORT.md, dashboard.html, scan_results.json.")
    p_rep.add_argument("--weak-seeds", type=int, default=20000, help="Integer seed sweep upper bound (default: 20000)")
    p_rep.add_argument("--time-window", type=int, default=86400, help="Half-window seconds around funding/puzzle TX (default: 86400 = ±24h)")
    p_rep.add_argument("--workers", type=int, default=1, help="Worker processes (hard-capped at 1 to protect #140 solver)")
    p_rep.add_argument("--out-dir", type=str, default="private", help="Private output directory (0600, never publish) for REPORT.md, dashboard.html, scan_results.json")
    p_rep.set_defaults(func=_cmd_report)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)
