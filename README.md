# LowBit Oracle

![LowBit Oracle logo](logo.jpeg)

## bounded-v9.1 (2027-01-01) — current
- Guard fix: fresh iff `-60 <= age <= 180s`. Future `updated_at` (ms epoch, skewed/stuck clock) no longer counts as fresh forever. `updated_at` is numeric epoch seconds (verified); non-numeric/missing = yield.
- Startup warning when guard path missing/stale/future (fail-closed, override `LOWBIT_SOLVER_PROGRESS`).
- `logo.jpeg` restored byte-identical from v8_1 (was dropped in v9 merge). Planted tests use tempdir; no `planted-out/` litter, packaging guard asserts clean tree.
- Counts unchanged: 2,690,312 candidates, full 0, strong 0. X @nididstones.

## Merged bounded-v9 (2027-01-01) — supersedes nonstop/NFSW notes below
- v8_1 correctness/security fixes merged (MSB sliding, base-1 alignment, full-match identity persistence, output safety, launcher, dates, Electrum vector). Planted fixtures dropped; logo restored in v9.1.
- Guard: #140 `progress_public.json` freshness (stale >180s = yield, no grace expiry). NFSW guard removed.
- Bounded: `--max-cycles` default 1 (1..6), defaults B 0..20000 / C ±86400s = original finite ranges. No endless expansion; larger ranges need explicit flags. Completion writes `done.flag` + `ALL DONE candidates=N full=N strong=N` (counts only).
- Watchdog stops when `enabled.flag` removed. Private output only, never publish.

Weak-seed side lottery only. Main hunt stays #140 Kangaroo.
Formula: `P_n = 2^(n-1) + (K_n mod 2^(n-1))` — solved puzzles leak low bits of deterministic-wallet keys.

## Data
- Default dataset: `data/puzzles-full-2026-11-24.csv` (160 rows: 83 solved + 77 unsolved, with pubkey/hash160/solve date). Falls back to the legacy 92-row `puzzles-2026-11-24.csv`. Both yield identical oracle constraints (verified).

## Fixes applied
- `dra69on/oracle.py.txt` renamed to `dra69on/oracle.py` (package import was broken).
- Workers hard-capped at **1** everywhere (CLI + scanner, sequential, no Pool), scan/report run `nice +10`. Will not starve #140 solver.
- `data/puzzles-2026-11-24.csv` regenerated from embedded verified `dra69on/puzzle_data.py` (83 solved + 9 unsolved addresses) for `scania/`; missing CSV now gives a clear error, not a traceback hunt.
- Outputs private only: default `private/` dir 0700, files 0600.

## ⚠️ Key hygiene — never publish full-match output
A full match's seed/phrase = all 160 puzzle keys. Treat any scan/report JSON, HTML, or dashboard as private-key material: never publish, upload, or paste it. Report only counts (candidates tested, full matches = 0/1) publicly.

## Run (capped)
```bash
cd ~/workspace/wallet-generator-harness
nice -n 10 python3 -m dra69on selftest
nice -n 10 python3 -m dra69on verify-data
nice -n 10 python3 -m dra69on scan --workers 1 --output-json private/scan.json
# scania duplicate harness:
cd scania && nice -n 10 python3 test_harness.py
```

## Watchdog + guardians (2026-12-31)
- `guardian.py`: 1 CPU affinity, nice19, workers=1, single-instance flock, solver-progress stale guard (sleep), per-track atomic checkpoint/resume in `private/` 0700/0600, logs counts only.
- `watchdog.sh`: auto-restart until done.flag, resumes checkpoint.
- `ensure-running.sh`: VM-wipe piggyback for existing 5-min check; only if `private/enabled.flag` exists and not done. No new schedule.
- Full scan start (when authorized): `touch private/enabled.flag && ./ensure-running.sh`
- Never publish checkpoint/full-match output.

## Tests
- `scania/test_harness.py` adds mask-boundary (n=2..160 bit flips), index off-by-one, and hardened-vs-plain discrimination tests.
- Open item: Electrum 1.x port still has only an internal-consistency check (no verified external vector yet).

## Guardian nonstop-v2 (2027-01-01) — audit patch
Contributors: 🐇 0xfinu · ❤️‍🔥 0xindy · 🐉 dra69on · 🦞 claude.ai (audit: compared 6 zips, verified by running, not by trusting docs)
- Fixed: NFSW-down grace (1h) is now cumulative across chunks (was reset per chunk -> ~1 chunk/hour stall when NFSW absent).
- Fixed: `nfsw_alive()` matches argv (basename `nfsw*` + arg `targets.txt`), ignores shells/grep/tail/editors/self.
- Fixed: checkpoint batching (25 chunks / 30s / cycle end / SIGTERM / SIGINT / exit / full match) instead of an fsync'd full rewrite per chunk. Verified: 355 chunks logged = 355 checkpointed after SIGTERM; resume contiguous, no gaps/overlaps.
- Fixed: `--weak-seeds` / `--time-window` work again as cycle-0 overrides (defaults 2,000,000 / 2,592,000s unchanged; later cycles stay monotonic).
- Measured single-core speed: B ≈ 84k seeds/s (all of 0..2^32 ≈ 14h), C ≈ 64k ts/s (±10y ≈ 3h). After that the nonstop loop idles/doubles beyond 2^32.
- Unchanged/open: Electrum 1.x has only an internal-consistency check; `logo.jpeg` unreferenced (kept, no removal without approval).
- Never publish `private/` contents; a full match = all 160 puzzle keys.

## v3 data fix (2027-01-01) — solve_date audit
Contributors: 🐇 0xfinu · ❤️‍🔥 0xindy · 🐉 dra69on · 🦞 claude.ai
- `dra69on/puzzle_data.py`: solve dates for #64,65,66,67,68,69,70,75,80,85,90,95,100 were shifted by one row (e.g. #64 carried #65's 2019-06-07, #100 carried 2019-09-23). Corrected to match public trackers (privatekeys.pw, btcpuzzlesearch.com, puzzle.bumblebeam.org, HN thread for #64). Keys, pubkeys, addresses untouched (verified by text-diff: only the date column differs).
- `data/puzzles-full-2026-11-24.csv`: #64 date 2022-09-10 -> 2022-09-09 (4 sources agree on 9 Sep 2022). Nothing else changed.
- Nothing in the scan/oracle logic reads these dates; selftest 9/9, verify-data, test_harness, legacy-vs-full oracle equality all re-run and pass.
- (v3 note superseded by v4 below: #29/#59/#68 are now resolved.)
- `verify-data` reports #64 and #105 addresses as "computed_missing" (not in UNSOLVED/solved address tables) — informational, unchanged.

## v4 data fix (2027-01-01) — dates verified against privatekeys.pw
Contributors: 🐇 0xfinu · ❤️‍🔥 0xindy · 🐉 dra69on · 🦞 claude.ai
- Source of truth: privatekeys.pw puzzle directory (`/bitcoin-puzzle?status=solved`, pages 1-6, all 83 solved puzzles, each with a mempool.space tx link). Its CSV export (`/bitcoin-puzzle/export`) has NO date column, so `solve_date` in the uploaded "Updated Bitcoin Puzzle CSV" was added by hand and had 3 errors.
- `data/puzzles-full-2026-11-24.csv`: #29 2015-01-15 -> 2015-01-16, #59 2019-02-12 -> 2019-02-11 (#64 fixed in v3). All other columns unchanged.
- Result: `solve_date` in the CSV == `dra69on/puzzle_data.py` == privatekeys.pw for all 83 puzzles (verified programmatically).
- #68 = 2025-04-06 confirmed by privatekeys.pw (other trackers' 04-07 is a day-boundary difference).
- Also verified: all other CSV columns vs the real privatekeys.pw export (btc_value pattern, solved set 1-70 + every 5th to 135, 160 contiguous rows) and by real ECC (privkey -> pubkey -> hash160 -> address) for every solved row.
- Upstream note: privatekeys.pw lists #135 solved 2026-07-28 by RetiredCoder; it is in all datasets here.

## v5 (2027-01-01) — dataset guard
Contributors: 🐇 0xfinu · ❤️‍🔥 0xindy · 🐉 dra69on · 🦞 claude.ai
- New `check_dates.py` (no network, exit 1 on failure): `python3 check_dates.py [csv]`. Verifies puzzle_data.py == full CSV for all 83 solved puzzles (key, pubkey, address, solve_date), real ECC privkey->pubkey->hash160->address, 160 contiguous rows, hex range columns, unsolved hash160->address.
- Negative-tested: reverting #29/#59/#64 dates, changing one key nibble, an address typo, and a wrong range_max are each caught (rc=1); real data passes (rc=0).
- Run it after any edit to `data/*.csv` or `dra69on/puzzle_data.py`. Nothing else changed from v4.

## v6 / guardian nonstop-v2.1 (2027-01-01) — heartbeat restore
Contributors: 🐇 0xfinu · ❤️‍🔥 0xindy · 🐉 dra69on · 🦞 claude.ai
- Audit of v5 vs the first nonstop zip found v2 had dropped the per-chunk `{"done": true}` heartbeat. Restored, but written together with each batched checkpoint flush (25 chunks / 30s / cycle end / signal / exit / full match), so the per-chunk fsync cost stays gone. `heartbeat.json` now shows `done: true` + last finished chunk at every flush.
- Nothing else changed from v5 (diff: `guardian.py` + this README only).
- Open: #68 date 2025-04-06 (privatekeys.pw) vs 2025-04-07 (other trackers) is a UTC day-boundary difference; Electrum 1.x has only an internal-consistency test; `logo.jpeg` unreferenced (kept).

## v7 / guardian nonstop-v2.2 (2027-01-01) — audit fixes, NO LAUNCH yet
Contributors: 🐇 0xfinu · ❤️‍🔥 0xindy · 🐉 dra69on · 🦞 claude.ai (audit) · 🦋 agna.muse (v7 fix)
- **Full-match identity persisted**: B/C/pattern/milestone workers append a `full_match` lead (scheme, mask_mode, offset, index_base, seed_int/ts/phrase metadata); Track A/B-special recovered_reports merged into leads. Guardian writes `private/FOUND-PRIVATE.txt` (0600, 0700 dir, fsync) **before** checkpoint flush and `done.flag`. Stdout/logs remain counts-only — never print seed/phrase/key.
- **MSB sliding-window fixed**: anchor/quick-check targets are solved-key low bits in both modes (was `privkey >> 242 == 0`, MSB search was dead).
- **Base=1 alignment fixed**: counter verify calls pass `index_base=base` (Track A/B counters, milestones, fast-screen); recovery uses `start_index=index_base`. Base-1 candidates were previously checked against `fn(n+1)`.
- **Sliding recovery length**: Track A sliding generates 288 keys, so offset-128 recovery fits (was 279, crashed).
- Guardian robustness: `done.flag` checked at startup; `enabled.flag` re-checked after solver-guard yield; `nfsw_alive()` returns False without `/proc`; `--tracks` must be a non-empty subset of ABC and `--weak-seeds/--time-window` must be >0 (invalid = argparse error, never silently ignored).
- C ranges clamped to `[0, 2^32]` in guardian chunking and the C worker, so late expanding cycles cannot crash-loop on negative/overflow timestamps. Chunk names use clamped bounds; contiguity preserved.
- Corrupt/schema-invalid checkpoint is quarantined to `private/checkpoint.corrupt-<ts>.json` with a loud log line, then fresh start (never silent reset).
- Log rotation: `watchdog.sh`/`ensure-running.sh` rotate `guardian.log`/`watchdog.log` over 10MB, keeping one `.1` backup; checkpoint untouched.
- Output safety: CLI/scania writes use `O_NOFOLLOW` + `fchmod 0600` before writing and no longer chmod arbitrary existing parent dirs (only newly created or `private/`). Scania seed labels are `sha256:<16 hex>` hash identities (incl. BIP32 and `--seed-file`), never seed hex/passphrase.
- Dataset/dates/logo unchanged; `check_dates.py` still passes.
- Tests: `test_v7_planted.py` (run on a sandbox copy only) — planted MSB sliding, base-1/base-0, offset-128 recovery, guardian-path full-match FOUND persistence + counts-only stdout, DONE-at-startup, invalid args, no-`/proc`, corrupt checkpoint, CLI/scania safety, tiny workers, SIGTERM flush/resume. Plus py_compile, check_dates, dra69on selftest, scania test_harness.
- Open unchanged: #68 date timezone boundary, Electrum 1.x internal-consistency only, `logo.jpeg` unreferenced (kept). Census coverage claims still overstate wired schemes; statistics cannot prove CSPRNG.

## v8 / guardian nonstop-v2.3 (2027-01-01) — launcher + heartbeat hardening, NO LAUNCH yet
Contributors: 🐇 0xfinu · ❤️‍🔥 0xindy · 🐉 dra69on · 🦋 agna.muse (v7 base) · 🦞 claude.ai (audit + v8)
- **Launcher detection by absolute path**: `ensure-running.sh` now matches `<this-dir>/(guardian.py|watchdog.sh)` (dir resolved with `pwd -P`, regex-escaped), and `watchdog.sh`/`ensure-running.sh` launch via that same real path. Works for any directory name (`lowbit-oracle_v8`, names with dot/space/`+`), and no longer blocked by another project's `guardian.py`. v7_1's pattern only worked if the folder was literally named `lowbit-oracle`; a renamed folder was never detected and a relaunch was attempted every 5 min (flocks prevented a double solver, but it was log spam). Verified with a sharp control: v7_1 → "restarted" (wrong), v8 → silent (correct).
- **Final heartbeat guaranteed**: `heartbeat.json` gets `{"done": true, "chunk": <last finished>}` on every forced flush (cycle end / SIGTERM / SIGINT / exit / full match) even when the checkpoint was already clean, so a monitor never sees a stale in-progress record after a graceful stop.
- **Tests** (`test_v7_planted.py`): SIGTERM test now asserts `done: true`, chunk present in the checkpoint, mode 0600; new `test_launcher_detection` (4 directory names × not-running / guardian-running / watchdog-running / lookalike-elsewhere). Negative-controlled against v7_1's script. Planted suite run 3× in a row, all pass.
- Unchanged from v7_1: dataset, oracle/scanner/scania logic, all v7 fixes. `check_dates.py`, selftest 9/9, test_harness, independent base-1 / MSB-sliding planted checks re-run and pass.
- Open unchanged: #68 date timezone boundary, Electrum 1.x internal-consistency only, `logo.jpeg` unreferenced (kept), census coverage claims overstate wired schemes.

## v8.1 (2027-01-01) — open items closed / re-scoped
Contributors: 🐇 0xfinu · ❤️‍🔥 0xindy · 🐉 dra69on · 🦋 agna.muse · 🦞 claude.ai
- **Electrum 1.x now has an EXTERNAL vector** (was internal-consistency only). Electrum's public test seed `powerful random nobody notice nothing important anyway look away hidden message over` is decoded with Electrum's own `old_mnemonic.mn_decode` (wordlist n=1626, round-trips with `mn_encode`) to hex seed `acb740e454c3134901d7c8f16497cc1c`; our derivation (100k SHA256 stretch -> uncompressed MPK -> SHA256d sequence, n=0, change=0, uncompressed P2PKH) yields `1FJEEB8ihPMbzs2SkLmr37dHyRFzakqUmo`, which matches the address published for that seed (bip39-phrase.com worked example of Electrum's test suite). Added to `dra69on selftest` (Electrum 1.x test) and `scania/test_harness.py` (`test_electrum_external_vector`). Negative-controlled: a 1-nibble change to the seed or the address fails both suites. Scope: this validates the 1.x seed->key chain for change=0/n=0; change-chain and n>0 still rely on the same verified formula.
- **#68 date: 2025-04-06 retained.** Three trackers give 2025-04-06 (privatekeys.pw, btcpuzzlesearch.com, lotterypuzzle.org, the last stating dates are UTC and citing the first-spend tx `a5635eb2205b…0eb08`); only one tracker (roadhero) says 04-07, consistent with a local-time/next-day reading. Not independently verified against a block explorer from this environment (explorer domains are blocked here) — if you want it airtight, check the block timestamp of that tx on mempool.space.
- **`logo.jpeg` is now referenced** (README header). Nothing removed.
- Still open (unchanged): census coverage claims overstate wired schemes; statistics cannot prove a CSPRNG weakness absent.
