"""Shipper row validation, poison-row isolation and replay, using a stub of the Snowflake connector."""
import json, os, sys, tempfile, unittest
HERE = os.path.dirname(__file__)
try:
    import snowflake.connector  # noqa
except ImportError:
    for m in [m for m in sys.modules if m == "snowflake" or m.startswith("snowflake.")]:
        del sys.modules[m]            # an unrelated 'snowflake' package may already be imported; the stub must win
    sys.path.insert(0, os.path.join(HERE, "stubs"))
TMP = tempfile.mkdtemp()
_ENV = dict(LOG_PATH=os.path.join(TMP, "events.jsonl"), SHIPPER_STATE=os.path.join(TMP, "state.json"), SHIPPER_DEAD_LETTER=os.path.join(TMP, "rejected.jsonl"))
_saved = {k: os.environ.get(k) for k in _ENV}
os.environ.update(_ENV)
sys.path.insert(0, os.path.join(HERE, "..", "shipper"))
import shipper as S  # noqa: E402  (reads its settings at import)
for _k, _v in _saved.items():                      # do not leak settings into other test modules
    os.environ.pop(_k, None) if _v is None else os.environ.__setitem__(_k, _v)
ERR = S.ERR

class Cursor:
    def __init__(s, conn): s.conn = conn
    def executemany(s, sql, rows):
        if s.conn.transient: raise ERR.OperationalError("network")
        if s.conn.systemic: raise ERR.ProgrammingError("table does not exist")
        if any(r[S.COLS.index("event")] == "poison" for r in rows): raise ERR.ProgrammingError("rejected row")
        s.conn.inserted += list(rows)
class Conn:
    def __init__(s, transient=False, systemic=False): s.inserted, s.transient, s.systemic = [], transient, systemic
    def cursor(s): return Cursor(s)

def line(event="ok", **kw):
    d = {"ts": "2026-12-20T01:02:03.456Z", "event": event, "event_id": os.urandom(4).hex()}; d.update(kw); return json.dumps(d)
def dead():
    p = S.DEAD
    if not os.path.exists(p): return []
    with open(p) as f: return [json.loads(l) for l in f if l.strip()]
def reset():
    for p in (S.DEAD, S.DEAD + ".replaying"):
        if os.path.exists(p): os.remove(p)
    S.poison["n"] = 0

class RowTests(unittest.TestCase):
    def test_coercion(self):
        row = dict(zip(S.COLS, S.to_row(line(client="bad\ud800", detail={"a": 1}, latency_ms=True, cpu_pct="NaN", ram_pct=12.5, status=200, upstream_up="yes", path="x" * 5000))))
        row["client"].encode("utf-8")                                    # lone surrogate neutralised: encodable
        self.assertEqual((row["latency_ms"], row["cpu_pct"], row["ram_pct"], row["status"], row["upstream_up"]), (None, None, 12.5, 200, None))
        self.assertEqual(row["detail"], '{"a": 1}'); self.assertEqual(len(row["path"]), 1000); self.assertEqual(row["ts"], "2026-12-20 01:02:03.456")
        nan = json.loads(line(cpu_pct=float("nan")))["cpu_pct"]; self.assertNotEqual(nan, nan)
        self.assertIsNone(dict(zip(S.COLS, S.to_row(line(cpu_pct=float("nan")))))["cpu_pct"])
    def test_rejects_unusable_lines(self):
        for bad in ("[]", "{}", line(ts="yesterday"), json.dumps({"ts": "2026-12-20T01:02:03.456Z", "event": "x"}), "not json", json.dumps({"ts": "2026-12-20T01:02:03.456Z", "event_id": "e"})):
            with self.assertRaises(ValueError, msg=bad): S.to_row(bad)
    def test_read_batch_keeps_going_and_keeps_bad_lines(self):
        reset(); p = os.path.join(TMP, "rb.jsonl")
        with open(p, "w") as f: f.write(line("a") + "\n" + "garbage\n" + line("b") + "\n")
        rows, off = S.read_batch(p, 0, 10)
        self.assertEqual(len(rows), 2); self.assertEqual(off, os.path.getsize(p)); d = dead(); self.assertEqual(len(d), 1); self.assertIn("unusable log line", d[0]["reason"])
    def test_partial_trailing_line_not_consumed(self):
        p = os.path.join(TMP, "partial.jsonl")
        with open(p, "w") as f: f.write(line("a") + "\n" + line("b")[:30])
        rows, off = S.read_batch(p, 0, 10); self.assertEqual(len(rows), 1); self.assertLess(off, os.path.getsize(p))

class ShipTests(unittest.TestCase):
    def setUp(s): reset()
    def rows(s, *events): return [S.to_row(line(e)) for e in events]
    def test_poison_row_is_isolated_and_the_rest_delivered(s):
        c = Conn(); S.ship(c, s.rows("a", "poison", "b", "c"))
        s.assertEqual(len(c.inserted), 3); d = dead(); s.assertEqual(len(d), 1); s.assertEqual(d[0]["row"]["event"], "poison")
    def test_systemic_failure_is_retried_not_discarded(s):
        c = Conn(systemic=True)
        with s.assertRaises(ERR.ProgrammingError): S.ship(c, s.rows("a", "b", "c", "d", "e"))
        s.assertEqual(dead(), []); s.assertEqual(c.inserted, [])
    def test_lone_poison_row_dead_lettered_after_five_tries(s):
        c, rows = Conn(), s.rows("poison")
        for _ in range(4):
            with s.assertRaises(ERR.ProgrammingError): S.ship(c, rows)
        s.assertEqual(dead(), []); S.ship(c, rows); s.assertEqual(len(dead()), 1); s.assertEqual(S.poison["n"], 0)
    def test_transient_errors_propagate_untouched(s):
        with s.assertRaises(ERR.OperationalError): S.ship(Conn(transient=True), s.rows("a", "b"))
        s.assertEqual(dead(), []); s.assertEqual(S.poison["n"], 0)
    def test_success_resets_poison_counter(s):
        S.poison["n"] = 3; S.ship(Conn(), s.rows("a")); s.assertEqual(S.poison["n"], 0)
    def test_replay_resends_and_clears(s):
        S.dead_letter("test", row=dict(zip(S.COLS, S.to_row(line("a")))))
        S.dead_letter("junk", note="not replayable")
        c, old = Conn(), S.connect; S.connect = lambda: c
        try: S.replay()
        finally: S.connect = old
        s.assertEqual(len(c.inserted), 1); left = dead(); s.assertEqual(len(left), 1); s.assertEqual(left[0]["reason"], "junk")
        s.assertFalse(os.path.exists(S.DEAD + ".replaying"))
    def test_interrupted_replay_loses_nothing(s):
        for e in ("a", "b"): S.dead_letter("test", row=dict(zip(S.COLS, S.to_row(line(e)))))
        c, old = Conn(systemic=True), S.connect; S.connect = lambda: c
        try: S.replay()
        finally: S.connect = old
        s.assertEqual(len(dead()), 2); s.assertEqual(c.inserted, [])
    def test_dead_letter_is_bounded(s):
        old = S.DEAD_MAX_BYTES; S.DEAD_MAX_BYTES = 10; s.addCleanup(lambda: setattr(S, "DEAD_MAX_BYTES", old))
        S.dead_letter("first", x=1); S.dead_letter("second", x=2); s.assertEqual(len(dead()), 1)

if __name__ == "__main__": unittest.main()
