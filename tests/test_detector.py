import unittest

from helpers import DAY, T0, OLD, files, hist, branch, snap
from lost_code_crypto.detector import (
    CodeLossDetector, LossEvent, RepoSnapshot, normalize_status,
    REPO_DELETED, DMCA_TAKEDOWN, FORCE_PUSH_ORPHAN, BRANCH_DELETED, MASS_DELETION,
)


class StatusTests(unittest.TestCase):
    def test_aliases(self):
        self.assertEqual(normalize_status(404), "deleted")
        self.assertEqual(normalize_status("GONE"), "deleted")
        self.assertEqual(normalize_status(451), "takedown")
        self.assertEqual(normalize_status("dmca"), "takedown")
        self.assertEqual(normalize_status("live"), "live")

    def test_unknown_status_raises(self):
        with self.assertRaises(ValueError):
            normalize_status("weird")

    def test_snapshot_properties(self):
        s = snap("a/b", T0, created=T0 - 10 * DAY, fls=files(4, 25))
        self.assertEqual(s.line_count, 100)
        self.assertEqual(s.file_count, 4)
        self.assertEqual(s.age_seconds, 10 * DAY)

    def test_snapshot_roundtrip_dict(self):
        s = snap("a/b", T0, branches={"main": branch(hist("a", 3))}, fls=files(2))
        s2 = RepoSnapshot.from_dict(s.to_dict())
        self.assertEqual(s.to_dict(), s2.to_dict())


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.d = CodeLossDetector()

    def test_first_snapshot_emits_nothing(self):
        self.assertEqual(self.d.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))})), [])

    def test_repo_deleted(self):
        self.d.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))}, fls=files(10)))
        ev = self.d.observe(snap("a/b", T0 + 1, status="404"))
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0].loss_type, REPO_DELETED)
        self.assertEqual(ev[0].lost_commits, ["a000", "a001", "a002"])
        self.assertEqual(ev[0].lines_lost, 500)
        self.assertEqual(ev[0].files_lost, 10)
        self.assertTrue(ev[0].fingerprint)

    def test_dmca(self):
        self.d.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))}, fls=files(10)))
        ev = self.d.observe(snap("a/b", T0 + 1, status=451))
        self.assertEqual([e.loss_type for e in ev], [DMCA_TAKEDOWN])

    def test_deleted_repo_observed_again_emits_nothing(self):
        self.d.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))}))
        self.d.observe(snap("a/b", T0 + 1, status="deleted"))
        self.assertEqual(self.d.observe(snap("a/b", T0 + 2, status="deleted")), [])

    def test_force_push_orphan(self):
        main = hist("c", 5)
        self.d.observe(snap("a/e", T0, branches={"main": branch(main)}, fls=files(5)))
        ev = self.d.observe(snap("a/e", T0 + 1, branches={"main": branch(main[:3] + hist("x", 2))}, fls=files(5)))
        self.assertEqual([e.loss_type for e in ev], [FORCE_PUSH_ORPHAN])
        self.assertEqual(ev[0].lost_commits, ["c003", "c004"])
        self.assertEqual(ev[0].lines_lost, 40)
        self.assertEqual(ev[0].before_head, "c004")
        self.assertEqual(ev[0].after_head, "x001")

    def test_fast_forward_is_not_force_push(self):
        main = hist("c", 5)
        self.d.observe(snap("a/e", T0, branches={"main": branch(main)}, fls=files(5)))
        ev = self.d.observe(snap("a/e", T0 + 1, branches={"main": branch(main + hist("c", 2, start=5))}, fls=files(6)))
        self.assertEqual(ev, [])

    def test_force_push_but_commits_kept_on_other_branch_is_not_loss(self):
        main = hist("c", 5)
        self.d.observe(snap("a/e", T0, branches={"main": branch(main), "backup": branch(main)}, fls=files(5)))
        ev = self.d.observe(snap("a/e", T0 + 1, branches={"main": branch(main[:3] + hist("x", 1)), "backup": branch(main)}, fls=files(5)))
        self.assertEqual(ev, [])

    def test_branch_deleted_with_unmerged_commits(self):
        main = hist("d", 5)
        wip = main + hist("e", 3)
        self.d.observe(snap("a/t", T0, branches={"main": branch(main), "wip": branch(wip)}))
        ev = self.d.observe(snap("a/t", T0 + 1, branches={"main": branch(main)}))
        self.assertEqual([e.loss_type for e in ev], [BRANCH_DELETED])
        self.assertEqual(ev[0].branch, "wip")
        self.assertEqual(ev[0].lost_commits, ["e000", "e001", "e002"])

    def test_branch_deleted_after_merge_is_not_loss(self):
        main = hist("d", 5)
        wip = main + hist("e", 2)
        merged = wip + hist("m", 1)
        self.d.observe(snap("a/t", T0, branches={"main": branch(main), "wip": branch(wip)}))
        ev = self.d.observe(snap("a/t", T0 + 1, branches={"main": branch(merged)}))
        self.assertEqual(ev, [])

    def test_mass_deletion_by_lines(self):
        self.d.observe(snap("a/d", T0, branches={"main": branch(hist("9", 3))}, fls=files(20, 50)))
        ev = self.d.observe(snap("a/d", T0 + 1, branches={"main": branch(hist("9", 4))}, fls=files(8, 50)))
        self.assertEqual([e.loss_type for e in ev], [MASS_DELETION])
        self.assertEqual(ev[0].lines_lost, 600)
        self.assertEqual(ev[0].files_lost, 12)
        self.assertEqual(len(ev[0].lost_files), 12)

    def test_small_deletion_is_not_mass(self):
        self.d.observe(snap("a/d", T0, branches={"main": branch(hist("9", 3))}, fls=files(20, 50)))
        ev = self.d.observe(snap("a/d", T0 + 1, branches={"main": branch(hist("9", 4))}, fls=files(18, 50)))
        self.assertEqual(ev, [])

    def test_mass_deletion_by_file_count(self):
        d = CodeLossDetector(mass_min_lines=10**6)
        d.observe(snap("a/d", T0, branches={"main": branch(hist("9", 3))}, fls=files(20, 5)))
        ev = d.observe(snap("a/d", T0 + 1, branches={"main": branch(hist("9", 4))}, fls=files(10, 5)))
        self.assertEqual([e.loss_type for e in ev], [MASS_DELETION])

    def test_repo_deletion_does_not_also_report_branches(self):
        main = hist("d", 5)
        self.d.observe(snap("a/t", T0, branches={"main": branch(main), "wip": branch(main + hist("e", 2))}))
        ev = self.d.observe(snap("a/t", T0 + 1, status="deleted"))
        self.assertEqual([e.loss_type for e in ev], [REPO_DELETED])

    def test_dict_snapshot_accepted(self):
        self.d.observe(snap("a/b", T0, branches={"main": branch(hist("a", 3))}).to_dict())
        ev = self.d.observe(snap("a/b", T0 + 1, status="deleted").to_dict())
        self.assertEqual(len(ev), 1)

    def test_repos_tracked_independently(self):
        self.d.observe(snap("a/one", T0, branches={"main": branch(hist("a", 3))}))
        self.d.observe(snap("a/two", T0, branches={"main": branch(hist("b", 3))}))
        self.assertEqual(self.d.observe(snap("a/two", T0 + 1, status="live")), [])
        self.assertEqual(len(self.d.observe(snap("a/one", T0 + 2, status="deleted"))), 1)


class FingerprintTests(unittest.TestCase):
    def _event(self, **kw):
        base = dict(repo="Acme/Rocket", loss_type=REPO_DELETED, observed_at=T0, before_head="a1",
                    lost_commits=["b", "a"], lines_lost=10)
        base.update(kw)
        e = LossEvent(**base)
        e.compute_fingerprint()
        return e

    def test_deterministic_and_time_independent(self):
        self.assertEqual(self._event().fingerprint, self._event(observed_at=T0 + 999).fingerprint)

    def test_commit_order_irrelevant(self):
        self.assertEqual(self._event(lost_commits=["a", "b"]).fingerprint,
                         self._event(lost_commits=["b", "a"]).fingerprint)

    def test_repo_case_insensitive(self):
        self.assertEqual(self._event().fingerprint, self._event(repo="acme/rocket").fingerprint)

    def test_different_loss_differs(self):
        self.assertNotEqual(self._event().fingerprint, self._event(loss_type=DMCA_TAKEDOWN).fingerprint)
        self.assertNotEqual(self._event().fingerprint, self._event(lost_commits=["c"]).fingerprint)
        self.assertNotEqual(self._event().fingerprint, self._event(repo="other/rocket").fingerprint)

    def test_fingerprint_is_sha256_hex(self):
        fp = self._event().fingerprint
        self.assertEqual(len(fp), 64)
        int(fp, 16)

    def test_mass_deletion_includes_lost_files(self):
        a = self._event(loss_type=MASS_DELETION, lost_files=["x.py"])
        b = self._event(loss_type=MASS_DELETION, lost_files=["y.py"])
        self.assertNotEqual(a.fingerprint, b.fingerprint)

    def test_recreated_and_redeleted_same_fingerprint(self):
        d = CodeLossDetector()
        s = dict(branches={"main": branch(hist("a", 3))}, fls=files(10))
        d.observe(snap("a/b", T0, **s))
        fp1 = d.observe(snap("a/b", T0 + 1, status="deleted"))[0].fingerprint
        d.observe(snap("a/b", T0 + 2, **s))
        fp2 = d.observe(snap("a/b", T0 + 3, status="deleted"))[0].fingerprint
        self.assertEqual(fp1, fp2)


if __name__ == "__main__":
    unittest.main()
