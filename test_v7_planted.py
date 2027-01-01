#!/usr/bin/env python3
"""v7 planted tests (agna.muse) + v8 additions (claude.ai: heartbeat assertion, launcher detection). Run on a COPY inside a sandbox; never launch
the real nonstop guardian/watchdog. Modes:
  (no arg)            full planted suite; guardian parts run in subprocesses
  --guardian-planted  stub worker returns a full match through guardian.main
  --guardian-smoke    stub worker returns counts; parent SIGTERMs for flush test
"""
import hashlib, json, os, signal, stat, subprocess, sys, time
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
PRIV = BASE / "private"
PLANTED_SEED = 4242424242
PLANTED_PHRASE = "planted-phrase-must-not-print"


def _solved():
    from dra69on.puzzle_data import load_solved_puzzles
    return {e.puzzle_num: e.privkey for e in load_solved_puzzles()}


def raw_lsb(n, solved):
    if n in solved:
        return solved[n] & ((1 << (n - 1)) - 1) if n > 1 else 0
    return (1 << (n - 1)) | 0x12345 & ((1 << (n - 1)) - 1) if n > 1 else 0


def test_msb_sliding():
    from dra69on.oracle import VerificationOracle
    solved = _solved(); o = VerificationOracle()
    keys = [0] * 300
    for n in range(1, 161):
        low = solved[n] & ((1 << (n - 1)) - 1) if n in solved and n > 1 else 0
        keys[5 + n - 1] = low << (256 - (n - 1)) if n > 1 else 0
    hits = o.search_sliding_window(keys, scheme="planted-msb", mask_mode="msb", max_offset=10)
    assert any(h.is_full_match and h.index_offset == 5 for h in hits), hits
    print("PASS msb-sliding planted offset=5 full")


def test_base1():
    from dra69on.oracle import VerificationOracle
    from dra69on.scanner import _fast_screen_digest_fn
    solved = _solved(); o = VerificationOracle()
    # fn(i): puzzle i raw key. base=1 stream keys=[fn(i+1) for i in range(160)]
    keys = [raw_lsb(i + 1, solved) for i in range(160)]
    r1 = o.verify_stream(iter(keys), scheme="planted-base1", index_offset=1, index_base=1)
    assert r1.is_full_match, r1
    keys0 = [raw_lsb(i + 1, solved) for i in range(160)]
    r0 = o.verify_stream(iter(keys0), scheme="planted-base0", index_offset=0, index_base=0)
    assert r0.is_full_match, r0
    # scanner fast-screen path with offset=1 (slot i = puzzle i, slot0 junk)
    def slot(i):
        return 0 if i == 0 else raw_lsb(i, solved)
    rf = _fast_screen_digest_fn(slot, index_offset=1, oracle=o)
    assert rf is not None and rf.is_full_match, rf
    print("PASS base-1 full (verify + fast-screen), base-0 full")


def test_offset128_recovery():
    from dra69on.oracle import VerificationOracle
    from dra69on.puzzle_data import load_solved_puzzles
    from dra69on.scanner import _record_oracle_result
    solved = _solved()
    o = VerificationOracle(solved=load_solved_puzzles())  # synthetic: skip exposed checks
    keys = [0] * 288
    for n in range(1, 161):
        keys[128 + n - 1] = (1 << (n - 1)) | (raw_lsb(n, solved) & ((1 << (n - 1)) - 1)) if n > 1 else 1
    hits = o.search_sliding_window(keys, scheme="planted-off128", mask_mode="lsb", max_offset=128)
    full = [h for h in hits if h.is_full_match and h.index_offset == 128]
    assert full, hits
    leads, recovered = [], []
    fm, sh = _record_oracle_result(full[0], o, lambda: keys, leads, recovered)
    assert fm == 1 and recovered and recovered[0]["full_match"] is True, (fm, recovered)
    print("PASS offset-128 sliding recovery (288 keys, no crash)")


def test_solver_guard():
    import guardian, json as _json, tempfile
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "progress_public.json"
        guardian.SOLVER_PROGRESS = p
        fresh, age = guardian.solver_fresh()
        assert fresh is False and age is None  # missing = yield, never unguarded
        p.write_text(_json.dumps({"updated_at": time.time() - 10000}))
        fresh, age = guardian.solver_fresh()
        assert fresh is False and age > 180  # stale = yield
        p.write_text(_json.dumps({"updated_at": time.time()}))
        fresh, age = guardian.solver_fresh()
        assert fresh is True and age <= 180
        guardian.solver_guard("test-chunk")  # fresh: returns immediately
        # v9.1 future-timestamp guard: small skew ok, future/ms/ISO yield
        p.write_text(_json.dumps({"updated_at": time.time() + 30}))
        assert guardian.solver_fresh()[0] is True  # within 60s skew
        for bad in (time.time() + 3600, time.time() + 31536000,
                    time.time() * 1000, "2027-01-01T00:00:00Z"):
            p.write_text(_json.dumps({"updated_at": bad}))
            assert guardian.solver_fresh()[0] is False, bad
        # startup warning fires (fail-closed not silent), names override
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            guardian.guard_startup_warning()
        assert "WARNING" in buf.getvalue() and "LOWBIT_SOLVER_PROGRESS" in buf.getvalue(), buf.getvalue()
    print("PASS #140 solver guard: missing/stale/future/ms/ISO yields, fresh+skew proceeds, startup warning")


def test_corrupt_checkpoint():
    import guardian
    PRIV.mkdir(exist_ok=True); os.chmod(PRIV, 0o700)
    (PRIV / "checkpoint.json").write_text("{corrupt!!")
    ck = guardian.load_checkpoint()
    assert ck == {"params": {}, "chunks": {}}
    assert list(PRIV.glob("checkpoint.corrupt-*.json")), "quarantine missing"
    (PRIV / "checkpoint.json").write_text(json.dumps({"chunks": {"B-0-1": "bad"}}))
    ck = guardian.load_checkpoint()
    assert ck["chunks"] == {}
    print("PASS corrupt checkpoint quarantined + fresh start")


def test_cli_scania_safety():
    # v9.1: tempdir only — v8/v8_1 shipped planted-out/ + planted-target.txt
    # litter because this test wrote into BASE. Packaging guard below.
    assert not (BASE / "planted-out").exists(), "planted-out litter in tree"
    assert not (BASE / "planted-target.txt").exists(), "planted-target.txt litter in tree"
    from dra69on.cli import _write_private
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        d = Path(td) / "planted-out"; d.mkdir(); os.chmod(d, 0o755)
        target = Path(td) / "planted-target.txt"; target.write_text("keep-me")
        link = d / "link.json"
        link.symlink_to(target)
        try:
            _write_private(link, "secret")
            raise AssertionError("symlink write was not refused")
        except OSError:
            pass
        assert target.read_text() == "keep-me"
        assert stat.S_IMODE(os.stat(d).st_mode) == 0o755, "arbitrary parent was chmodded"
        ok = d / "ok.json"; _write_private(ok, "{}")
        assert stat.S_IMODE(os.stat(ok).st_mode) == 0o600
    sys.path.insert(0, str(BASE / "scania"))
    import harness
    seed = b"planted-secret-seed"
    assert harness.seed_id(seed) == "sha256:" + hashlib.sha256(seed).hexdigest()[:16]
    assert "seed.hex()" not in Path(harness.__file__).read_text()
    print("PASS cli O_NOFOLLOW/no-arbitrary-chmod/0600 + scania hash labels")


def test_tiny_workers():
    from dra69on.scanner import _worker_time_gap_chunk, _worker_weak_seed_range
    c, fm, sh, leads = _worker_weak_seed_range((0, 5))
    assert c > 0 and fm == 0
    c2, fm2, sh2, leads2 = _worker_time_gap_chunk((-100, 5))  # clamped, no crash
    assert c2 > 0 and fm2 == 0
    c3, *_ = _worker_time_gap_chunk(((1 << 32) - 2, (1 << 32) + 100))
    assert c3 > 0
    print("PASS tiny B/C worker smoke + C clamp negative/overflow")


def guardian_planted():
    import guardian
    from dra69on import scanner
    PRIV.mkdir(exist_ok=True); os.chmod(PRIV, 0o700)
    (PRIV / "enabled.flag").write_text("1")
    for f in ("done.flag", "FOUND-PRIVATE.txt", "checkpoint.json"):
        (PRIV / f).unlink(missing_ok=True)
    guardian.solver_guard = lambda chunk: None
    scanner._worker_weak_seed_range = lambda args: (
        10, 1, 0, [{"full_match": True, "scheme": "planted-scheme", "mask_mode": "lsb",
                    "offset": 1, "index_base": 1, "matched_bits": 3767,
                    "metadata": {"seed_int": PLANTED_SEED, "phrase": PLANTED_PHRASE}}])
    sys.argv = ["guardian.py", "--tracks", "B", "--weak-seeds", "2000"]
    try:
        guardian.main()
        raise AssertionError("guardian did not exit on full match")
    except SystemExit as e:
        assert e.code == 0, e.code
    print("guardian-planted subprocess done")


def guardian_smoke():
    import guardian
    from dra69on import scanner
    PRIV.mkdir(exist_ok=True); os.chmod(PRIV, 0o700)
    (PRIV / "enabled.flag").write_text("1")
    guardian.solver_guard = lambda chunk: None
    def slow(args):
        time.sleep(0.02)
        return 1, 0, 0, []
    scanner._worker_weak_seed_range = slow
    from types import SimpleNamespace
    scanner.run_track_b_weak_seeds = lambda **kw: SimpleNamespace(
        candidates_tested=1, full_matches=0, strong_prefix_hits=0,
        partial_leads=[], recovered_reports=[])
    sys.argv = ["guardian.py", "--tracks", "B", "--weak-seeds", "200000"]
    guardian.main()


def _run(mode, timeout=60):
    return subprocess.run([sys.executable, str(BASE / "test_v7_planted.py"), mode],
                          capture_output=True, text=True, timeout=timeout, cwd=BASE)


def test_guardian_path():
    r = _run("--guardian-planted")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert str(PLANTED_SEED) not in r.stdout and PLANTED_PHRASE not in r.stdout, r.stdout
    found = PRIV / "FOUND-PRIVATE.txt"; done = PRIV / "done.flag"
    assert found.exists() and done.exists()
    assert found.stat().st_mtime <= done.stat().st_mtime, "FOUND not before done.flag"
    assert stat.S_IMODE(os.stat(found).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(PRIV).st_mode) == 0o700
    payload = json.loads(found.read_text())
    lead = payload["full_match_leads"][0]
    assert lead["metadata"]["seed_int"] == PLANTED_SEED and lead["scheme"] == "planted-scheme"
    ck = json.loads((PRIV / "checkpoint.json").read_text())
    assert any(v.get("full_matches") == 1 for v in ck["chunks"].values())
    print("PASS guardian-path full match: FOUND-PRIVATE identity, 0600, before done, stdout counts-only")
    # DONE at startup: rerun exits clean, no new chunk work
    r2 = _run("--guardian-done-check")
    assert r2.returncode == 0 and "done.flag present" in r2.stdout, (r2.stdout, r2.stderr)
    print("PASS done.flag at startup exits clean")


def test_invalid_args():
    for argv in (["--tracks", "X"], ["--tracks", ""], ["--tracks", "AA"],
                 ["--weak-seeds", "0"], ["--weak-seeds", "-5"], ["--time-window", "0"], ["--max-cycles", "0"], ["--max-cycles", "99"]):
        r = subprocess.run([sys.executable, str(BASE / "guardian.py"), *argv],
                           capture_output=True, text=True, timeout=30, cwd=BASE)
        assert r.returncode == 2, (argv, r.returncode, r.stdout, r.stderr)
    print("PASS invalid tracks/overrides rejected rc=2")


def _contiguous_b():
    ck = json.loads((PRIV / "checkpoint.json").read_text())
    ranges = sorted((int(k.split("-")[1]), int(k.split("-")[2]))
                    for k in ck["chunks"] if k.startswith("B-") and k != "B-special")
    assert ranges and ranges[0][0] == 0, ranges[:3]
    for (a, b), (c, d) in zip(ranges, ranges[1:]):
        assert b == c, (ranges,)
    return ranges


def test_sigterm_resume():
    for f in ("done.flag", "FOUND-PRIVATE.txt", "checkpoint.json"):
        (PRIV / f).unlink(missing_ok=True)
    counts = []
    for _ in range(2):
        p = subprocess.Popen([sys.executable, str(BASE / "test_v7_planted.py"), "--guardian-smoke"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=BASE)
        time.sleep(1.2)
        p.send_signal(signal.SIGTERM)
        out, _ = p.communicate(timeout=30)
        assert p.returncode == 0, (p.returncode, out)
        counts.append(len(_contiguous_b()))
        # v8: final heartbeat must say done=True and name a chunk that is really in the checkpoint
        hb = json.loads((PRIV / "heartbeat.json").read_text())
        ck = json.loads((PRIV / "checkpoint.json").read_text())["chunks"]
        assert hb.get("done") is True and hb.get("chunk") in ck, (hb, len(ck))
        assert stat.S_IMODE((PRIV / "heartbeat.json").stat().st_mode) == 0o600
    assert counts[1] > counts[0], counts
    print(f"PASS guardian SIGTERM flush + resume contiguous B chunks {counts} + final done-heartbeat")


def test_launcher_detection():
    """v8: ensure-running.sh must see OUR guardian/watchdog in ANY directory name, and ignore lookalikes."""
    import shutil, tempfile
    base = Path(tempfile.mkdtemp(prefix="lbo-launch-"))
    try:
        for name in ("lowbit-oracle", "lowbit-oracle_v8", "lowbit oracle v8+x.y", "plain"):
            d = base / name; (d / "private").mkdir(parents=True)
            shutil.copy(BASE / "ensure-running.sh", d / "ensure-running.sh")
            (d / "watchdog.sh").write_text("#!/bin/bash\nexit 0\n"); os.chmod(d / "watchdog.sh", 0o755)
            (d / "private" / "enabled.flag").write_text("1")
            def run():
                r = subprocess.run(["bash", str(d / "ensure-running.sh")], capture_output=True, text=True, timeout=20)
                time.sleep(0.3)  # let a just-launched stub watchdog exit
                return r.stdout.strip()
            real = Path(os.path.realpath(d))
            def fake(path):  # live process whose cmdline looks like a solver at `path`
                return subprocess.Popen(["bash", "-c", f'exec -a "python3 {path}" sleep 15'])
            # 1) nothing running -> must launch (stub watchdog exits at once)
            assert run() == "restarted", f"{name}: should launch when nothing runs"
            # 2) our guardian running -> must NOT launch
            p = fake(real / "guardian.py"); time.sleep(0.3)
            try: assert run() == "", f"{name}: missed our running guardian"
            finally: p.kill(); p.wait()
            # 3) our watchdog running -> must NOT launch
            p = fake(real / "watchdog.sh"); time.sleep(0.3)
            try: assert run() == "", f"{name}: missed our running watchdog"
            finally: p.kill(); p.wait()
            # 4) a different project's guardian.py -> must still launch
            p = fake(base / "elsewhere" / "guardian.py"); time.sleep(0.3)
            try: assert run() == "restarted", f"{name}: unrelated guardian.py suppressed launch"
            finally: p.kill(); p.wait()
        print("PASS launcher detection: any dir name (dot/space/+/_v8), ignores lookalikes")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def main():
    if "--guardian-planted" in sys.argv:
        guardian_planted(); return 0
    if "--guardian-done-check" in sys.argv:
        import guardian
        sys.argv = ["guardian.py", "--tracks", "B", "--weak-seeds", "2000"]
        return guardian.main()
    if "--guardian-smoke" in sys.argv:
        guardian_smoke(); return 0
    test_msb_sliding(); test_base1(); test_offset128_recovery()
    test_solver_guard(); test_corrupt_checkpoint(); test_cli_scania_safety()
    test_tiny_workers(); test_guardian_path(); test_invalid_args(); test_sigterm_resume()
    test_launcher_detection()
    print("ALL V7 PLANTED TESTS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
