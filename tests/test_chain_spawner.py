import copy
import unittest

from helpers import DAY, T0, files, hist, branch, snap
from lost_code_crypto.chain import MiniChain, ChainError, compute_supply
from lost_code_crypto.detector import CodeLossDetector, LossEvent, REPO_DELETED, DMCA_TAKEDOWN
from lost_code_crypto.spawner import Spawner


def meta(repo="acme/rocket", loss_type=REPO_DELETED, fp="ab" * 32):
    return {"repo": repo, "loss_type": loss_type, "lost_commits": ["a1"], "lines_lost": 100,
            "loss_fingerprint": fp, "observed_at": T0}


def make_chain(supply=1000, difficulty=2):
    return MiniChain("LCTEST", "Lost test", meta(), supply, T0, difficulty=difficulty)


class SupplyTests(unittest.TestCase):
    def test_formula(self):
        self.assertEqual(compute_supply(0, 0), 1000)
        self.assertEqual(compute_supply(500, 4), 1000 + 500 + 200)

    def test_scales_with_loss(self):
        self.assertGreater(compute_supply(5000, 10), compute_supply(500, 10))
        self.assertGreater(compute_supply(500, 10), compute_supply(500, 1))

    def test_cap(self):
        self.assertEqual(compute_supply(10**9, 10**6), 1_000_000)

    def test_negative_inputs_clamped(self):
        self.assertEqual(compute_supply(-5, -5), 1000)


class ChainTests(unittest.TestCase):
    def test_genesis_records_metadata_and_supply(self):
        c = make_chain(1234)
        g = c.blocks[0]
        self.assertEqual(g["index"], 0)
        self.assertEqual(g["data"]["loss"]["repo"], "acme/rocket")
        self.assertEqual(g["data"]["loss"]["loss_fingerprint"], "ab" * 32)
        self.assertEqual(c.initial_supply, 1234)
        self.assertEqual(c.balance(c.owner), 1234)
        self.assertEqual(c.owner, "owner:acme/rocket")

    def test_genesis_meets_difficulty(self):
        c = make_chain(difficulty=3)
        self.assertTrue(c.blocks[0]["hash"].startswith("000"))

    def test_mining_is_deterministic(self):
        a, b = make_chain(), make_chain()
        self.assertEqual(a.blocks[0]["hash"], b.blocks[0]["hash"])
        self.assertEqual(a.blocks[0]["nonce"], b.blocks[0]["nonce"])

    def test_difficulty_bounds(self):
        with self.assertRaises(ValueError):
            make_chain(difficulty=9)

    def test_transfer_and_mining(self):
        c = make_chain(1000)
        c.transfer(c.owner, "alice", 300, T0 + 1)
        self.assertEqual(len(c.pending), 1)
        blk = c.mine(T0 + 2)
        self.assertEqual(blk["index"], 1)
        self.assertEqual(blk["prev_hash"], c.blocks[0]["hash"])
        self.assertEqual(c.pending, [])
        self.assertEqual(c.balance("alice"), 300)
        self.assertEqual(c.balance(c.owner), 700)
        self.assertEqual(c.accounts(), sorted([c.owner, "alice"]))
        self.assertTrue(c.verify()[0])

    def test_pending_counts_against_balance(self):
        c = make_chain(100)
        c.transfer(c.owner, "alice", 60, T0)
        with self.assertRaises(ChainError):
            c.transfer(c.owner, "bob", 60, T0)

    def test_invalid_transfers(self):
        c = make_chain(100)
        for args in [(c.owner, "a", 0), (c.owner, "a", -5), (c.owner, "a", 1.5), (c.owner, "a", True),
                     (c.owner, "a", 101), ("nobody", "a", 1), (c.owner, c.owner, 1), ("", "a", 1)]:
            with self.subTest(args=args):
                with self.assertRaises(ChainError):
                    c.transfer(*args, T0)
        self.assertEqual(c.pending, [])

    def test_supply_conserved(self):
        c = make_chain(1000)
        c.transfer(c.owner, "alice", 400, T0)
        c.transfer("alice", "bob", 150, T0)
        c.mine(T0 + 1)
        c.transfer("bob", c.owner, 50, T0 + 2)
        c.mine(T0 + 3)
        self.assertEqual(sum(c.balances().values()), 1000)
        self.assertEqual(len(c.blocks), 3)
        self.assertTrue(c.verify()[0])

    def test_empty_block_mining_ok(self):
        c = make_chain()
        c.mine(T0 + 1)
        self.assertTrue(c.verify()[0])

    def test_tamper_transaction_amount(self):
        c = make_chain()
        c.transfer(c.owner, "alice", 10, T0)
        c.mine(T0 + 1)
        c.blocks[1]["transactions"][0]["amount"] = 11
        ok, probs = c.verify()
        self.assertFalse(ok)
        self.assertTrue(any("tampered" in p for p in probs))

    def test_tamper_genesis_metadata(self):
        c = make_chain()
        c.blocks[0]["data"]["loss"]["repo"] = "evil/repo"
        self.assertFalse(c.verify()[0])

    def test_tamper_with_recomputed_hash_breaks_link_and_difficulty(self):
        c = make_chain(difficulty=2)
        c.transfer(c.owner, "alice", 10, T0)
        c.mine(T0 + 1)
        c.transfer(c.owner, "bob", 10, T0)
        c.mine(T0 + 2)
        b = c.blocks[1]
        b["transactions"][0]["amount"] = 500
        b["hash"] = MiniChain.block_hash(b)  # attacker recomputes this block's hash only
        ok, probs = c.verify()
        self.assertFalse(ok)
        self.assertTrue(any("block 2: broken link" in p for p in probs))

    def test_deleted_block_detected(self):
        c = make_chain()
        c.transfer(c.owner, "alice", 10, T0)
        c.mine(T0 + 1)
        c.transfer("alice", "bob", 5, T0)
        c.mine(T0 + 2)
        del c.blocks[1]
        self.assertFalse(c.verify()[0])

    def test_overspend_injected_into_block_detected(self):
        c = make_chain(100, difficulty=1)
        c.mine(T0 + 1)
        b = c.blocks[1]
        b["transactions"] = [{"type": "transfer", "from": "alice", "to": "bob", "amount": 5, "memo": ""}]
        c._seal(b)
        ok, probs = c.verify()
        self.assertFalse(ok)
        self.assertTrue(any("overspend" in p for p in probs))

    def test_summary(self):
        s = make_chain().summary()
        self.assertEqual(s["ticker"], "LCTEST")
        self.assertTrue(s["valid"])
        self.assertEqual(s["loss_type"], REPO_DELETED)

    def test_chains_are_isolated(self):
        a, b = make_chain(), make_chain()
        a.transfer(a.owner, "alice", 10, T0)
        a.mine(T0)
        self.assertEqual(b.balance("alice"), 0)
        self.assertEqual(len(b.blocks), 1)


def loss(repo, loss_type=REPO_DELETED, fp=None):
    e = LossEvent(repo=repo, loss_type=loss_type, observed_at=T0, lost_commits=["a1", "a2"], lines_lost=300)
    e.fingerprint = fp or (repo + loss_type).encode().hex().ljust(64, "0")[:64]
    return e


class SpawnerTests(unittest.TestCase):
    def test_spawn_creates_coin(self):
        sp = Spawner(difficulty=2)
        c = sp.spawn(loss("acme/rocket"), T0)
        self.assertEqual(c.ticker, "LCROCKDEL")
        self.assertIn("acme/rocket", c.name)
        self.assertEqual(c.initial_supply, 1000 + 300 + 100)
        self.assertEqual(c.metadata["loss_fingerprint"], loss("acme/rocket").fingerprint)
        self.assertTrue(c.verify()[0])

    def test_ticker_codes_per_loss_type(self):
        sp = Spawner(difficulty=1)
        self.assertEqual(sp.spawn(loss("acme/legal", DMCA_TAKEDOWN), T0).ticker, "LCLEGADMCA")

    def test_ticker_collision_resolved(self):
        sp = Spawner(difficulty=1)
        a = sp.spawn(loss("one/rocket", fp="11" * 32), T0)
        b = sp.spawn(loss("two/rocket", fp="22" * 32), T0)
        c = sp.spawn(loss("three/rocket", fp="33" * 32), T0)
        self.assertEqual(a.ticker, "LCROCKDEL")
        self.assertEqual(len({a.ticker, b.ticker, c.ticker}), 3)
        self.assertTrue(b.ticker.startswith("LCROCKDEL"))

    def test_ticker_handles_odd_repo_names(self):
        sp = Spawner(difficulty=1)
        c = sp.spawn(loss("o/..--"), T0)
        self.assertTrue(c.ticker.startswith("LCLOST"))

    def test_same_event_cannot_spawn_twice(self):
        sp = Spawner(difficulty=1)
        e = loss("acme/rocket")
        sp.spawn(e, T0)
        with self.assertRaises(ValueError):
            sp.spawn(e, T0 + 1)

    def test_custom_supply_params(self):
        sp = Spawner(difficulty=1, supply_params={"base": 10, "cap": 50})
        self.assertEqual(sp.spawn(loss("acme/rocket"), T0).initial_supply, 50)


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.sp = Spawner(difficulty=1)
        self.sp.spawn(loss("acme/rocket"), T0)
        self.sp.spawn(loss("acme/legal", DMCA_TAKEDOWN), T0)
        self.sp.spawn(loss("other/rocket", DMCA_TAKEDOWN, fp="ff" * 32), T0)
        self.reg = self.sp.registry

    def test_search_by_repo(self):
        self.assertEqual(len(self.reg.search(repo="ACME/rocket")), 1)

    def test_search_by_ticker(self):
        t = self.reg.coins[0].ticker
        self.assertEqual(len(self.reg.search(ticker=t.lower())), 1)
        self.assertIs(self.reg.get(t), self.reg.coins[0])

    def test_search_by_loss_type(self):
        self.assertEqual(len(self.reg.search(loss_type=DMCA_TAKEDOWN)), 2)

    def test_combined_search(self):
        self.assertEqual(len(self.reg.search(repo="other/rocket", loss_type=DMCA_TAKEDOWN)), 1)
        self.assertEqual(len(self.reg.search(repo="other/rocket", loss_type=REPO_DELETED)), 0)

    def test_stats(self):
        s = self.reg.stats()
        self.assertEqual(s["coins"], 3)
        self.assertEqual(s["repos"], 3)
        self.assertEqual(s["by_loss_type"], {DMCA_TAKEDOWN: 2, REPO_DELETED: 1})
        self.assertEqual(s["total_supply"], 3 * 1400)
        self.assertEqual(s["total_lines_lost"], 900)
        self.assertTrue(s["all_chains_valid"])

    def test_stats_flag_tampered_chain(self):
        self.reg.coins[0].blocks[0]["nonce"] += 1
        self.assertFalse(self.reg.stats()["all_chains_valid"])


if __name__ == "__main__":
    unittest.main()
