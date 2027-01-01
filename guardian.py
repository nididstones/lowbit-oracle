#!/usr/bin/env python3
"""Watchdog/guardian for capped weak-seed scan. Private output only, counts in logs.

bounded-v9.1 (2027-01-01): guard rejects future updated_at beyond 60s skew
(-60 <= age <= 180; ms-epoch/skewed clock no longer disables guard), startup
warning when guard path missing/stale (fail-closed), logo.jpeg restored,
planted tests use tempdir (no planted-out/ litter). Counts unchanged.
MERGED bounded-v9 (2027-01-01, user-approved): v8_1 correctness/security fixes
merged into ours; NFSW guard REPLACED with #140 progress-freshness guard
(~/workspace/bitcoin-puzzle-140/progress_public.json, stale >180s = yield);
nonstop-expanding REPLACED with bounded cycles (--max-cycles default 1,
defaults B 0..20000 / C +/-86400s = original finite scan ranges). Expanding
ranges require explicit --weak-seeds/--time-window/--max-cycles. On bounded
completion writes done.flag + ALL DONE counts line. History below is v8_1's.

GUARDIAN_VERSION = nonstop-v2.3 (2027-01-01) — lowbit-oracle v8
Contributors: 🐇 0xfinu (direction/approval) · ❤️‍🔥 0xindy (nonstop design) ·
  🐉 dra69on (dra69on scanner) · 🦞 claude.ai (audit + v2 patch + v2.1 heartbeat restore) ·
  🦋 agna.muse (v7 fix: full-match persistence, MSB/base-1/sliding fixes, robustness) ·
  🦞 claude.ai (v8: guaranteed final 'done' heartbeat on exit/SIGTERM)
v2 fixes (verified by test, not trusted):
- solver guard: 1h "NFSW down" grace is now measured across chunks (down_since),
  not reset per chunk -> no more 1 chunk/hour stall when NFSW is absent
- nfsw_alive(): argv-aware match (argv basename starts with 'nfsw' AND an arg
  is targets.txt; shells/editors/grep/self excluded) instead of substring match
- checkpoint batching: flushed every 25 chunks or 30s, at cycle end, on
  SIGTERM/SIGINT/exit (was a full fsync'd rewrite after every chunk)
- --weak-seeds / --time-window are honoured again as cycle-0 overrides
  (defaults unchanged: 2,000,000 seeds / 2,592,000s)

Patched 2027-01-01 (indy approved):
- solver guard checks the real NFSW scanner process (was a nonexistent
  progress_public.json path, so it never guarded); re-checked before every chunk
- intra-track checkpointing: Track B in 2,000-seed chunks, Track C in
  21,600s chunks; a kill/VM wipe resumes at the last finished chunk
- Track A remains one chunk (monolithic phrase corpus)

v7 / nonstop-v2.2 fixes (agna.muse, planted-test verified, no launch):
- full match: identity lead persisted to private/FOUND-PRIVATE.txt (0600,
  fsync) BEFORE checkpoint flush and done.flag; stdout stays counts-only
- done.flag checked at startup; enabled.flag re-checked after solver guard
- nfsw_alive() returns False when /proc is missing (no crash)
- --tracks/--weak-seeds/--time-window validated (invalid = argparse error)
- C ranges clamped to [0, 2^32] so late cycles cannot crash-loop on
  negative/overflow timestamps (chunk names use clamped bounds)
- corrupt checkpoint quarantined to private/checkpoint.corrupt-<ts>.json
  with a loud log line, then fresh start (never silent reset)
"""
import argparse, fcntl, json, os, signal, sys, time
GUARDIAN_VERSION = 'bounded-v9.1'
from pathlib import Path
BASE = Path(__file__).resolve().parent
PRIV = BASE / 'private'; CK = PRIV / 'checkpoint.json'; HB = PRIV / 'heartbeat.json'
DONE = PRIV / 'done.flag'; ENABLED = PRIV / 'enabled.flag'
FOUND = PRIV / 'FOUND-PRIVATE.txt'  # v7: full-match identity, private only

def priv():
    if PRIV.is_symlink(): raise SystemExit('private guard: private/ is a symlink, refusing')
    PRIV.mkdir(exist_ok=True); os.chmod(PRIV, 0o700)
    gi = BASE / '.gitignore'
    if not gi.exists() or 'private/' not in gi.read_text():
        raise SystemExit('private guard: .gitignore missing private/')

def _fsync_dir(d):
    try:
        fd = os.open(d, os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
    except OSError: pass

def atomic(p, obj):
    priv(); t = p.with_suffix('.tmp')
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(t, flags, 0o600)
    with os.fdopen(fd, 'w') as f:
        os.fchmod(f.fileno(), 0o600)  # before write (v7)
        json.dump(obj, f); f.flush(); os.fsync(f.fileno())
    os.replace(t, p); os.chmod(p, 0o600); _fsync_dir(PRIV)

def write_found(chunk, leads):
    """Persist full-match identity BEFORE checkpoint/done.flag (v7).

    Counts-only stdout: identity (seed/ts/phrase metadata) goes only into
    private/FOUND-PRIVATE.txt, 0600 in the 0700 private dir, fsync'd.
    """
    priv()
    payload = {'chunk': chunk, 'ts': time.time(), 'guardian_version': GUARDIAN_VERSION,
               'full_match_leads': leads}
    t = PRIV / 'FOUND-PRIVATE.tmp'
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(t, flags, 0o600)
    with os.fdopen(fd, 'w') as f:
        os.fchmod(f.fileno(), 0o600)
        json.dump(payload, f, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
    os.replace(t, FOUND); os.chmod(FOUND, 0o600); _fsync_dir(PRIV)

def load_checkpoint():
    """Load checkpoint; quarantine corrupt/schema-invalid file loudly (v7)."""
    if not CK.exists(): return {'params': {}, 'chunks': {}}
    try:
        ck = json.loads(CK.read_text())
        if not isinstance(ck, dict) or not isinstance(ck.get('chunks'), dict):
            raise ValueError('checkpoint schema: chunks dict missing')
        for name, v in ck['chunks'].items():
            if not isinstance(v, dict): raise ValueError(f'chunk {name} not a dict')
            for k in ('candidates_tested', 'full_matches', 'strong_prefix_hits'):
                if not isinstance(v.get(k, 0), (int, float)):
                    raise ValueError(f'chunk {name}.{k} not numeric')
        ck.setdefault('params', {})
        return ck
    except Exception as e:
        priv()
        q = PRIV / f'checkpoint.corrupt-{int(time.time())}.json'
        try: os.replace(CK, q); os.chmod(q, 0o600)
        except OSError: q = None
        print(f'WARNING corrupt checkpoint quarantined to {q} ({type(e).__name__}); starting fresh', flush=True)
        return {'params': {}, 'chunks': {}}

SOLVER_PROGRESS = Path(os.environ.get(
    'LOWBIT_SOLVER_PROGRESS',
    str(BASE.parent / 'bitcoin-puzzle-140' / 'progress_public.json')))
GUARD_STALE_SEC = 180
GUARD_FUTURE_SKEW_SEC = 60  # v9.1: tolerate small clock skew, reject future stamps
GUARD_POLL_SEC = float(os.environ.get('LOWBIT_GUARD_POLL_SEC', '60'))

def solver_fresh():
    """#140 guard: fresh iff -60 <= age <= 180s.

    updated_at is numeric epoch seconds (verified in real progress_public.json).
    Future stamps beyond skew (ms epoch, skewed/stuck clock) are NOT fresh:
    v9 treated any negative age as fresh forever, silently disabling the guard.
    Missing/unreadable/non-numeric (e.g. ISO string) = not fresh (fail closed).
    """
    try:
        age = time.time() - float(json.loads(SOLVER_PROGRESS.read_text())['updated_at'])
        return -GUARD_FUTURE_SKEW_SEC <= age <= GUARD_STALE_SEC, age
    except Exception:
        return False, None

def guard_startup_warning():
    """Warn loudly at startup if the fail-closed guard will yield (v9.1).

    Default path assumes ../bitcoin-puzzle-140/progress_public.json; a
    different layout means the scanner waits forever with no scan. Point
    LOWBIT_SOLVER_PROGRESS at the real file to override.
    """
    fresh, age = solver_fresh()
    if fresh: return
    why = ('missing/unreadable' if age is None else
           f'updated_at {-age:.0f}s in the future' if age < 0 else
           f'stale {age:.0f}s')
    print(f'WARNING solver guard fail-closed: #140 progress {why} at '
          f'{SOLVER_PROGRESS}; scanner will yield (no scan) until fresh. '
          f'If the solver lives elsewhere, set LOWBIT_SOLVER_PROGRESS.',
          flush=True)

def solver_guard(chunk):
    # #140 solver has priority: while its progress is stale/missing (possible
    # VM-wipe restore in flight), yield entirely and re-check. No grace expiry:
    # scanner never runs unguarded. enabled.flag removal stops the yield.
    while True:
        fresh, age = solver_fresh()
        if fresh: return
        if not ENABLED.exists():
            print('enabled.flag removed during guard, stopping gracefully', flush=True)
            raise SystemExit(0)
        why = ('missing/unreadable' if age is None else
               f'updated_at {-age:.0f}s in the future' if age < 0 else f'stale {age:.0f}s')
        print(f"solver guard: #140 progress {why}, yielding {GUARD_POLL_SEC:.0f}s before {chunk}", flush=True)
        atomic(HB, {'ts': time.time(), 'chunk': chunk, 'yielding': True, 'pid': os.getpid()})
        time.sleep(GUARD_POLL_SEC)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--weak-seeds', type=int, default=20000, help='cycle-0 B upper bound (bounded default 20000)')
    ap.add_argument('--time-window', type=int, default=86400, help='cycle-0 C half-window seconds (bounded default 86400)')
    ap.add_argument('--max-cycles', type=int, default=1, help='bounded cycles, 1..6 (default 1, no endless expansion)')
    ap.add_argument('--tracks', default='ABC')
    a = ap.parse_args()
    # v7 validation: invalid values are errors, never silently ignored
    tracks = ''.join(c for c in 'ABC' if c in a.tracks)
    if not a.tracks or set(a.tracks) - set('ABC') or len(set(a.tracks)) != len(a.tracks):
        ap.error('--tracks must be a non-empty subset of ABC, no repeats')
    a.tracks = tracks
    if a.weak_seeds <= 0:
        ap.error('--weak-seeds must be > 0')
    if a.time_window <= 0:
        ap.error('--time-window must be > 0')
    if not 1 <= a.max_cycles <= 6:
        ap.error('--max-cycles must be 1..6 (bounded, no endless expansion)')
    priv()
    if DONE.exists():  # v7: direct guardian rerun after a solve exits clean
        print('done.flag present, already solved/stopped; exiting', flush=True)
        return 0
    guard_startup_warning()  # v9.1: fail-closed must not be silent
    try: os.nice(19)
    except OSError: pass
    try:
        cpus = sorted(os.sched_getaffinity(0))
        if len(cpus) > 1: os.sched_setaffinity(0, {cpus[-1]})  # 1 CPU only
    except Exception: pass
    lock = open(PRIV / 'guardian.lock', 'w')
    try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError: print('already running'); return 0
    sys.path.insert(0, str(BASE))
    from dra69on.scanner import (run_track_a_phrases, run_track_b_weak_seeds,
        _worker_weak_seed_range, _worker_time_gap_chunk,
        _scan_milestone_timestamps, _oracle_from_targets)
    from dra69on.puzzle_data import PUZZLE_TX_META
    ck = load_checkpoint()
    # Non-stop expanding (indy 2027-01-01): cycle 0 = B 0..2M, C +/-30d
    # (chunk names unchanged, existing checkpoint preserved); each later
    # cycle only scans NEW ranges (B annulus, C time annulus), never repeats.
    # Stops only on full match (writes done.flag) or enabled.flag removal.
    ck['params'] = {'mode': 'bounded', 'tracks': a.tracks, 'max_cycles': a.max_cycles, 'weak_seeds': a.weak_seeds, 'time_window': a.time_window, 'v': 9}
    ck.setdefault('chunks', {})

    def totals():
        return (sum(v.get('candidates_tested', 0) for v in ck['chunks'].values()),
                sum(v.get('full_matches', 0) for v in ck['chunks'].values()),
                sum(v.get('strong_prefix_hits', 0) for v in ck['chunks'].values()))

    def write_summary(cycle):
        total, full, strong = totals()
        atomic(PRIV / 'scan-summary-private.json',
               {'total_candidates': total, 'full_matches': full,
                'strong_prefix_hits': strong, 'cycle': cycle,
                'chunks_done': len(ck['chunks']), 'nonstop': False, 'bounded': True})
        return total, full, strong

    _ckst = {'dirty': 0, 'last': time.time(), 'name': None}
    def flush_ck(force=False):
        # batched checkpoint: every 25 chunks / 30s / cycle end / signal / exit / full match
        if not _ckst['dirty'] and not force: return
        if force or _ckst['dirty'] >= 25 or time.time() - _ckst['last'] >= 30:
            if _ckst['dirty']: atomic(CK, ck)
            _ckst['dirty'] = 0; _ckst['last'] = time.time()
            if _ckst['name']:  # v2.1 batched 'done' heartbeat; v2.3: also written on forced flush with nothing dirty
                atomic(HB, {'ts': time.time(), 'chunk': _ckst['name'], 'done': True})

    def _term(signum, frame): raise SystemExit(0)   # lets finally: flush run
    signal.signal(signal.SIGTERM, _term); signal.signal(signal.SIGINT, _term)

    def run_chunk(name, fn):
        if name in ck['chunks']: return False
        if not ENABLED.exists():
            print('enabled.flag removed, stopping gracefully', flush=True)
            raise SystemExit(0)
        solver_guard(name)
        if not ENABLED.exists():  # v7: re-check after guard yield
            print('enabled.flag removed during guard, stopping gracefully', flush=True)
            raise SystemExit(0)
        atomic(HB, {'ts': time.time(), 'chunk': name, 'pid': os.getpid()})
        t0 = time.time(); cand, full, strong, leads = fn()
        if full:
            # v7: identity FIRST, before checkpoint flush / done.flag.
            identity = [l for l in leads if isinstance(l, dict) and l.get('full_match')] or list(leads)
            write_found(name, identity)
            print('FULL MATCH: identity in private/FOUND-PRIVATE.txt, do not publish', flush=True)
        ck['chunks'][name] = {'candidates_tested': cand, 'full_matches': full,
            'strong_prefix_hits': strong, 'partial_leads': leads,
            'elapsed_sec': round(time.time() - t0, 1)}
        _ckst['dirty'] += 1; _ckst['name'] = name; flush_ck()
        print(f'chunk {name} done candidates={cand} full={full} strong={strong}', flush=True)
        if full:
            flush_ck(True)
            write_summary(-1)
            fd = os.open(DONE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                os.fchmod(f.fileno(), 0o600); f.write(str(time.time()))
                f.flush(); os.fsync(f.fileno())
            _fsync_dir(PRIV)
            raise SystemExit(0)
        return True

    # (B upper bound, C half-window seconds) per cycle; then doubling forever
    plan = [(2_000_000, 2_592_000), (10_000_000, 7_776_000),
            (50_000_000, 31_536_000), (250_000_000, 63_072_000),
            (1_000_000_000, 157_680_000), (4_294_967_296, 315_360_000)]
    plan[0] = (a.weak_seeds, a.time_window)  # bounded cycle-0, keep plan monotonic
    for k in range(1, len(plan)):
        plan[k] = (max(plan[k][0], plan[k-1][0] + 1), max(plan[k][1], plan[k-1][1] + 1))
    fund = PUZZLE_TX_META['funding_timestamp_utc']
    puzz = PUZZLE_TX_META['puzzle_timestamp_utc']
    prev_b, prev_w = 0, 0
    try:
        for cycle in range(a.max_cycles):  # bounded: no endless expansion
            b_hi, w = plan[cycle]
            print(f'cycle {cycle} start B {prev_b}..{b_hi} C +/-{w}s capped workers=1 nice19', flush=True)
            if cycle == 0 and 'A' in a.tracks:
                def track_a():
                    r = run_track_a_phrases()
                    leads = list(r.partial_leads) + [{'full_match': True, **rep}
                                                     for rep in r.recovered_reports]  # v7 identity
                    return r.candidates_tested, r.full_matches, r.strong_prefix_hits, leads
                run_chunk('A', track_a)
            if 'B' in a.tracks:
                if cycle == 0:
                    def track_b_special():
                        r = run_track_b_weak_seeds(max_int_seed=0, workers=1)
                        leads = list(r.partial_leads) + [{'full_match': True, **rep}
                                                         for rep in r.recovered_reports]  # v7 identity
                        return r.candidates_tested, r.full_matches, r.strong_prefix_hits, leads
                    run_chunk('B-special', track_b_special)
                step = 2000 if cycle == 0 else 100_000
                for s in range(prev_b, b_hi, step):
                    e = min(s + step, b_hi)
                    run_chunk(f'B-{s}-{e}', lambda s=s, e=e: _worker_weak_seed_range((s, e)))
            if 'C' in a.tracks:
                if cycle == 0:
                    run_chunk('C-milestones', lambda: _scan_milestone_timestamps(_oracle_from_targets()))
                    ranges = [(fund - w, puzz + w)]
                else:
                    ranges = [(fund - w, fund - prev_w), (puzz + prev_w, puzz + w)]
                for lo, hi in ranges:
                    lo = max(0, lo); hi = min(1 << 32, hi)  # v7 clamp: no negative/overflow ts chunks
                    for s in range(lo, hi, 21600):
                        e = min(s + 21600, hi)
                        run_chunk(f'C-{s}-{e}', lambda s=s, e=e: _worker_time_gap_chunk((s, e)))
            flush_ck(True)
            total, full, strong = write_summary(cycle)
            print(f'cycle {cycle} done total_candidates={total} full={full} strong={strong} bounded {cycle+1}/{a.max_cycles}', flush=True)
            prev_b, prev_w = b_hi, w
        flush_ck(True)
        total, full, strong = write_summary(a.max_cycles - 1)
        fd = os.open(DONE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            os.fchmod(f.fileno(), 0o600); f.write(str(time.time()))
            f.flush(); os.fsync(f.fileno())
        _fsync_dir(PRIV)
        print(f'ALL DONE candidates={total} full={full} strong={strong}', flush=True)
        return 0
    finally:
        flush_ck(True)

if __name__ == '__main__':
    raise SystemExit(main())
