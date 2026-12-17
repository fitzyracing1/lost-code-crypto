import io
import unittest
from contextlib import redirect_stdout

from helpers import DAY, T0, OLD, files, hist, branch, snap
from lost_code_crypto.engine import LostCodeEngine
from lost_code_crypto.guard import GuardConfig
from lost_code_crypto import demo


def engine(**cfg):
    return LostCodeEngine(guard_config=GuardConfig(**cfg) if cfg else None, difficulty=2)


class EngineTests(unittest.TestCase):
    def test_baseline_then_delete_spawns(self):
        e = engine()
        self.assertEqual(e.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))}, fls=files(10))), [])
        r = e.observe(snap("a/b", T0 + 1, status="deleted"))
        self.assertEqual(r[0]["status"], "spawned")
        self.assertEqual(len(e.registry.coins), 1)

    def test_duplicate_rejected(self):
        e = engine()
        s = dict(branches={"main": branch(hist("a", 3))}, fls=files(10))
        e.observe(snap("a/b", T0, **s))
        e.observe(snap("a/b", T0 + 1, status="deleted"))
        e.observe(snap("a/b", T0 + 2, **s))
        r = e.observe(snap("a/b", T0 + 3, status="deleted"))
        self.assertEqual(r[0]["reason"], "DUPLICATE")
        self.assertEqual(len(e.registry.coins), 1)

    def test_rejected_event_does_not_count_as_duplicate_later(self):
        e = engine()
        e.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))}, fls=files(10)))
        e.guard.set_safe_mode(True)
        ev = e.detector.compare(e.detector.snapshots["a/b"], snap("a/b", T0 + 1, status="deleted"))[0]
        ev.compute_fingerprint()
        self.assertEqual(e.process_event(ev)["reason"], "SAFE_MODE")
        e.guard.set_safe_mode(False)
        self.assertEqual(e.process_event(ev)["status"], "spawned")
        self.assertEqual(e.process_event(ev)["reason"], "DUPLICATE")

    def test_throwaway_rejections(self):
        e = engine()
        e.observe(snap("s/young", T0, created=T0 - DAY, branches={"main": branch(hist("a", 3))}, fls=files(10)))
        self.assertEqual(e.observe(snap("s/young", T0 + 1, status="deleted", created=T0 - DAY))[0]["reason"], "REPO_TOO_YOUNG")
        e.observe(snap("s/tiny", T0, branches={"main": branch(hist("a", 3))}, fls=files(1, 5)))
        self.assertEqual(e.observe(snap("s/tiny", T0 + 1, status="deleted"))[0]["reason"], "REPO_TOO_SMALL")
        self.assertEqual(e.registry.coins, [])

    def test_pause_keeps_state_so_loss_found_after_resume(self):
        e = engine()
        e.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))}, fls=files(10)))
        e.guard.pause()
        self.assertEqual(e.observe(snap("a/b", T0 + 1, status="deleted"))[0]["reason"], "PAUSED")
        e.guard.resume()
        r = e.observe(snap("a/b", T0 + 2, status="deleted"))
        self.assertEqual(r[0]["status"], "spawned")

    def test_kill_switch(self):
        e = engine()
        e.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))}, fls=files(10)))
        e.guard.kill()
        self.assertEqual(e.observe(snap("a/b", T0 + 1, status="deleted"))[0]["reason"], "KILL_SWITCH")
        self.assertEqual(e.registry.coins, [])

    def test_transfers_through_engine(self):
        e = engine()
        e.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))}, fls=files(10)))
        t = e.observe(snap("a/b", T0 + 1, status="deleted"))[0]["ticker"]
        c = e.registry.get(t)
        self.assertEqual(e.transfer(t, c.owner, "alice", 100, T0 + 2), (True, "OK"))
        self.assertEqual(c.balance("alice"), 100)
        self.assertFalse(e.transfer(t, "alice", "bob", 10**9, T0 + 3)[0])
        self.assertEqual(e.transfer("NOPE", "a", "b", 1, T0 + 3), (False, "UNKNOWN_COIN"))
        e.guard.pause()
        self.assertEqual(e.transfer(t, c.owner, "alice", 1, T0 + 4), (False, "PAUSED"))
        e.guard.resume()
        e.guard.kill()
        self.assertEqual(e.transfer(t, c.owner, "alice", 1, T0 + 5), (False, "KILL_SWITCH"))
        self.assertTrue(c.verify()[0])

    def test_audit_records_everything_and_verifies(self):
        e = engine()
        e.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))}, fls=files(10)))
        e.observe(snap("a/b", T0 + 1, status="deleted"))
        acts = e.audit.actions()
        self.assertIn("LOSS_DETECTED", acts)
        self.assertIn("COIN_SPAWNED", acts)
        self.assertTrue(e.audit.verify()[0])
        spawned = [x for x in e.audit.entries if x["action"] == "COIN_SPAWNED"][0]
        self.assertEqual(spawned["details"]["genesis_hash"], e.registry.coins[0].blocks[0]["hash"])

    def test_all_five_loss_types_end_to_end(self):
        e = engine(global_max_per_window=100)
        e.observe(snap("r/del", T0, branches={"main": branch(hist("a", 3))}, fls=files(10)))
        e.observe(snap("r/dmca", T0, branches={"main": branch(hist("b", 3))}, fls=files(10)))
        m = hist("c", 5)
        e.observe(snap("r/fp", T0, branches={"main": branch(m)}, fls=files(10)))
        bm = hist("d", 5)
        e.observe(snap("r/br", T0, branches={"main": branch(bm), "wip": branch(bm + hist("e", 2))}, fls=files(10)))
        e.observe(snap("r/mass", T0, branches={"main": branch(hist("f", 3))}, fls=files(20)))
        e.observe(snap("r/del", T0 + 1, status="deleted"))
        e.observe(snap("r/dmca", T0 + 1, status=451))
        e.observe(snap("r/fp", T0 + 1, branches={"main": branch(m[:2] + hist("x", 1))}, fls=files(10)))
        e.observe(snap("r/br", T0 + 1, branches={"main": branch(bm)}, fls=files(10)))
        e.observe(snap("r/mass", T0 + 1, branches={"main": branch(hist("f", 4))}, fls=files(5)))
        types = sorted(c.metadata["loss_type"] for c in e.registry.coins)
        self.assertEqual(types, ["BRANCH_DELETED", "DMCA_TAKEDOWN", "FORCE_PUSH_ORPHAN", "MASS_DELETION", "REPO_DELETED"])
        self.assertEqual(len({c.ticker for c in e.registry.coins}), 5)

    def test_deterministic_runs(self):
        def run():
            e = engine()
            e.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))}, fls=files(10)))
            e.observe(snap("a/b", T0 + 1, status="deleted"))
            return [c.blocks[0]["hash"] for c in e.registry.coins], [x["hash"] for x in e.audit.entries]
        self.assertEqual(run(), run())


class DemoTests(unittest.TestCase):
    def test_demo_all_checks_pass(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = demo.run(verbose=True)
        self.assertEqual(res["failed"], 0)
        self.assertGreaterEqual(res["steps"], 30)
        self.assertNotIn("[FAIL]", buf.getvalue())

    def test_demo_is_deterministic(self):
        a = demo.run(verbose=False)
        b = demo.run(verbose=False)
        self.assertEqual(a["stats"], b["stats"])
        self.assertEqual(a["rejected"], b["rejected"])

    def test_demo_main_exit_code(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(demo.main(), 0)


class NoNetworkTests(unittest.TestCase):
    def test_no_network_modules_imported(self):
        import pathlib
        root = pathlib.Path(__file__).resolve().parent.parent / "lost_code_crypto"
        for p in root.glob("*.py"):
            src = p.read_text()
            for bad in ("socket", "urllib", "http.client", "requests"):
                self.assertNotIn("import " + bad, src, "%s imports %s" % (p.name, bad))


if __name__ == "__main__":
    unittest.main()
