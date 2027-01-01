#!/usr/bin/env python3
"""Dataset consistency check: dra69on/puzzle_data.py  <->  data/puzzles-full-*.csv

Added 2027-01-01 (v5) after the solve_date audit found a hand-edited CSV with
3 wrong dates and a 1-row-shifted date column in puzzle_data.py.
Contributors: 🐇 0xfinu · ❤️‍🔥 0xindy · 🐉 dra69on · 🦞 claude.ai

Checks (exit 1 on any failure, no network):
  1. same 83 solved puzzles in both sources
  2. private key / public key / address / solve_date identical per puzzle
  3. real ECC: privkey -> pubkey -> hash160 -> address for every solved row
  4. CSV structure: 160 contiguous rows, range_min/max (hex) == 2^(n-1) / 2^n-1,
     solved <=> private_key present, unsolved hash160 -> address
  5. solve_date values are ISO (YYYY-MM-DD); ordering is not assumed (puzzles were solved out of order)
Usage:  python3 check_dates.py [path/to/puzzles-full.csv]
"""
import csv, re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from dra69on import puzzle_data as P
from dra69on import secp256k1 as S

def main(argv):
    csv_path = Path(argv[1]) if len(argv) > 1 else ROOT / 'data' / 'puzzles-full-2026-11-24.csv'
    rows = {int(r['bits']): r for r in csv.DictReader(open(csv_path, encoding='utf-8-sig'))}
    bad = []
    def fail(msg): bad.append(msg)

    if sorted(rows) != list(range(1, 161)): fail(f'CSV rows not 1..160 contiguous ({len(rows)} rows)')
    pd = {n: (k, pub, addr, d) for n, k, pub, addr, d in P._SOLVED_ROWS}
    cs = {n for n, r in rows.items() if r['private_key'].strip()}
    if set(pd) != cs: fail(f'solved sets differ: only-puzzle_data={sorted(set(pd)-cs)} only-csv={sorted(cs-set(pd))}')

    iso = re.compile(r'^\d{4}-\d{2}-\d{2}$')
    for n in sorted(set(pd) & cs):
        k, pub, addr, d = pd[n]; r = rows[n]
        if int(k, 16) != int(r['private_key'], 16): fail(f'#{n} private key differs')
        if pub.lower() != r['public_key'].strip().lower(): fail(f'#{n} public key differs')
        if addr != r['address'].strip(): fail(f'#{n} address differs')
        if d != r['solve_date'].strip(): fail(f'#{n} solve_date differs: puzzle_data={d} csv={r["solve_date"].strip()}')
        if not iso.match(d) or not iso.match(r['solve_date'].strip()): fail(f'#{n} solve_date not ISO')
        kk = int(k, 16)
        if not ((1 << (n - 1)) <= kk < (1 << n)): fail(f'#{n} key outside range')
        p = S.pubkey_from_privkey(kk, True)
        if p.hex() != pub.lower(): fail(f'#{n} privkey does not derive to pubkey')
        h = S.hash160(p)
        if h.hex() != r['hash160_compressed'].strip().lower(): fail(f'#{n} hash160 mismatch')
        if S.p2pkh_address_from_hash160(h) != addr: fail(f'#{n} address does not derive from key')

    for n, r in rows.items():
        if int(r['range_min'], 16) != 1 << (n - 1) or int(r['range_max'], 16) != (1 << n) - 1:
            fail(f'#{n} range columns wrong')
        if S.p2pkh_address_from_hash160(bytes.fromhex(r['hash160_compressed'])) != r['address']:
            fail(f'#{n} hash160 does not match address')
        if not r['private_key'].strip() and r['public_key'].strip():
            if S.hash160(bytes.fromhex(r['public_key'])).hex() != r['hash160_compressed']:
                fail(f'#{n} exposed pubkey does not match hash160')

    if bad:
        print(f'DATASET CHECK FAILED ({len(bad)} problem(s)):'); [print('  -', b) for b in bad]; return 1
    print(f'DATASET CHECK PASSED: {len(pd)} solved puzzles identical in puzzle_data.py and {csv_path.name} '
          f'(keys, pubkeys, addresses, solve_dates, ECC, ranges); 160 rows')
    return 0

if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
