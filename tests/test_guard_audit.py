import copy
import os
import tempfile
import unittest

from helpers import DAY, T0
from lost_code_crypto.audit import AuditLog
from lost_code_crypto.detector import LossEvent, REPO_DELETED
from lost_code_crypto.guard import Guard, GuardConfig


def ev(repo="a/b", fp="f1", age=100 * DAY, lines=1000):
    e = LossEvent(repo=repo, loss_type=REPO_DELETED, observed_at=T0, repo_age_seconds=age, repo_lines_before=lines)
    e.fingerprint = fp
    return e


class AuditTests(unittest.TestCase):
    def test_empty_log_verifies(self):
        self.assertEqual(AuditLog().verify(), (True, None))

    def test_chain_links(self):
        log = AuditLog()
        a = log.append(1, "A")
        b = log.append(2, "B", {"x": 1})
        self.assertEqual(b["prev_hash"], a["hash"])
        self.assertEqual(a["prev_hash"], "0" * 64)
        self.assertEqual(log.verify(), (True, None))
        self.assertEqual(len(log), 2)
        self.assertEqual(log.actions(), ["A", "B"])

    def test_detects_modified_entry(self):
        log = AuditLog()
        for i in range(5):
            log.append(i, "A%d" % i)
        log.entries[2]["details"]["evil"] = True
        self.assertEqual(log.verify(), (False, 2))

    def test_detects_deleted_entry(self):
        log = AuditLog()
        for i in range(5):
            log.append(i, "A%d" % i)
        del log.entries[2]
        self.assertFalse(log.verify()[0])

    def test_detects_reordered_entries(self):
        log = AuditLog()
        for i in range(4):
            log.append(i, "A%d" % i)
        log.entries[1], log.entries[2] = log.entries[2], log.entries[1]
        self.assertFalse(log.verify()[0])

    def test_detects_rehashed_forgery_breaks_next_link(self):
        from lost_code_crypto.audit import canonical, sha256_hex
        log = AuditLog()
        for i in range(4):
            log.append(i, "A%d" % i)
        e = log.entries[1]
        e["action"] = "FORGED"
        e["hash"] = sha256_hex(canonical({k: v for k, v in e.items() if k != "hash"}))
        ok, bad = log.verify()
        self.assertFalse(ok)
        self.assertEqual(bad, 2)

    def test_file_mirror(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "audit.jsonl")
            log = AuditLog(p)
            log.append(1, "A")
            log.append(2, "B")
            with open(p) as fh:
                self.assertEqual(len(fh.read().strip().splitlines()), 2)


class GuardTests(unittest.TestCase):
    def test_allows_normal_event(self):
        self.assertEqual(Guard().check(ev(), T0), (True, "OK"))

    def test_too_young(self):
        self.assertEqual(Guard().check(ev(age=2 * DAY), T0)[1], "REPO_TOO_YOUNG")

    def test_too_small(self):
        self.assertEqual(Guard().check(ev(lines=50), T0)[1], "REPO_TOO_SMALL")

    def test_thresholds_configurable(self):
        g = Guard(GuardConfig(min_repo_age_seconds=DAY, min_repo_lines=10))
        self.assertTrue(g.check(ev(age=2 * DAY, lines=50), T0)[0])

    def test_duplicate(self):
        g = Guard()
        e = ev()
        g.record_mint(e, T0)
        self.assertEqual(g.check(e, T0 + 100 * DAY)[1], "DUPLICATE")

    def test_repo_cooldown(self):
        g = Guard()
        g.record_mint(ev(fp="f1"), T0)
        self.assertEqual(g.check(ev(fp="f2"), T0 + DAY)[1], "REPO_COOLDOWN")
        self.assertTrue(g.check(ev(fp="f2"), T0 + 8 * DAY)[0])

    def test_repo_rate_limit(self):
        g = Guard(GuardConfig(per_repo_cooldown_seconds=0, per_repo_max_per_window=2, per_repo_window_seconds=30 * DAY))
        g.record_mint(ev(fp="f1"), T0)
        g.record_mint(ev(fp="f2"), T0 + 1)
        self.assertEqual(g.check(ev(fp="f3"), T0 + 2)[1], "REPO_RATE_LIMIT")
        self.assertTrue(g.check(ev(fp="f3"), T0 + 31 * DAY)[0])

    def test_global_rate_limit(self):
        g = Guard(GuardConfig(global_max_per_window=2, global_window_seconds=DAY))
        g.record_mint(ev(repo="a/1", fp="f1"), T0)
        g.record_mint(ev(repo="a/2", fp="f2"), T0 + 1)
        self.assertEqual(g.check(ev(repo="a/3", fp="f3"), T0 + 2)[1], "GLOBAL_RATE_LIMIT")
        self.assertTrue(g.check(ev(repo="a/3", fp="f3"), T0 + DAY + 2)[0])

    def test_repo_cooldown_is_case_insensitive(self):
        g = Guard()
        g.record_mint(ev(repo="A/B", fp="f1"), T0)
        self.assertEqual(g.check(ev(repo="a/b", fp="f2"), T0 + 1)[1], "REPO_COOLDOWN")

    def test_safe_mode(self):
        g = Guard()
        g.set_safe_mode(True)
        self.assertEqual(g.mode(), "safe")
        self.assertEqual(g.check(ev(), T0)[1], "SAFE_MODE")
        g.set_safe_mode(False)
        self.assertEqual(g.mode(), "normal")
        self.assertTrue(g.check(ev(), T0)[0])

    def test_pause_resume(self):
        g = Guard()
        g.pause()
        self.assertEqual(g.mode(), "paused")
        self.assertEqual(g.check(ev(), T0)[1], "PAUSED")
        g.resume()
        self.assertTrue(g.check(ev(), T0)[0])

    def test_kill_switch_permanent(self):
        g = Guard()
        g.kill()
        self.assertEqual(g.mode(), "killed")
        self.assertEqual(g.check(ev(), T0)[1], "KILL_SWITCH")
        self.assertFalse(g.resume())
        self.assertFalse(g.set_safe_mode(False))
        self.assertFalse(g.pause())
        self.assertEqual(g.check(ev(), T0)[1], "KILL_SWITCH")

    def test_controls_are_audited(self):
        log = AuditLog()
        g = Guard(audit=log)
        g.set_safe_mode(True)
        g.pause()
        g.resume()
        g.kill()
        self.assertEqual(log.actions(), ["SAFE_MODE_ON", "PAUSED", "RESUMED", "KILL_SWITCH"])
        self.assertTrue(log.verify()[0])


if __name__ == "__main__":
    unittest.main()
