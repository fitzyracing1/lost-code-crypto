"""Deterministic multi-scenario demo. Local simulation only: no network, no real wallets."""
import copy
import sys

from .detector import (LossEvent, RepoSnapshot, BranchState, REPO_DELETED, DMCA_TAKEDOWN,
                       FORCE_PUSH_ORPHAN, BRANCH_DELETED, MASS_DELETION)
from .engine import LostCodeEngine
from .guard import GuardConfig

DAY = 86400
T0 = 1_760_000_000  # fixed simulated clock start
OLD = T0 - 400 * DAY  # repos created well before the minimum age


def files(n, lines_each=50, prefix="src/f"):
    return {"%s%03d.py" % (prefix, i): {"digest": "d%03d" % i, "lines": lines_each} for i in range(n)}


def hist(prefix, n, lines=20, start=0):
    return [{"sha": "%s%03d" % (prefix, i), "lines": lines} for i in range(start, start + n)]


def branch(history):
    return {"head": history[-1]["sha"] if history else "", "history": history}


def snap(repo, t, status="live", created=OLD, branches=None, fls=None, default="main"):
    return RepoSnapshot(repo=repo, observed_at=t, status=status, created_at=created,
                        branches=branches or {}, files=fls if fls is not None else {}, default_branch=default)


class Checker:
    def __init__(self):
        self.steps = 0
        self.failed = 0

    def check(self, label, cond, detail=""):
        self.steps += 1
        ok = bool(cond)
        if not ok:
            self.failed += 1
        print("  [%s] step %02d: %s%s" % ("PASS" if ok else "FAIL", self.steps, label,
                                         (" -> " + detail) if detail else ""))
        return ok


def run(verbose=True):
    out = print if verbose else (lambda *a, **k: None)
    ck = Checker()
    cfg = GuardConfig(global_max_per_window=6)
    eng = LostCodeEngine(guard_config=cfg)
    spawned = {}

    out("lost-code-crypto demo (local simulation: no network, no real wallets, no on-chain launches)")
    out("")
    out("Scenario 1: baseline snapshots (no losses yet)")
    base_main = hist("a", 6)
    eng.observe(snap("acme/rocket", T0, branches={"main": branch(base_main)}, fls=files(20)))
    eng.observe(snap("acme/legal", T0, branches={"main": branch(hist("b", 5))}, fls=files(12)))
    g_main = hist("c", 5)
    g_feat = g_main[:3] + hist("f", 3)  # feature branched before the commits that get orphaned
    eng.observe(snap("acme/engine", T0, branches={"main": branch(g_main), "feature": branch(g_feat)}, fls=files(15)))
    d_main = hist("d", 5)
    d_feat = d_main + hist("e", 4)
    eng.observe(snap("acme/tools", T0, branches={"main": branch(d_main), "wip": branch(d_feat)}, fls=files(18)))
    eng.observe(snap("acme/docs", T0, branches={"main": branch(hist("9", 4))}, fls=files(30, 40)))
    ck.check("five repos tracked, zero coins", len(eng.registry.coins) == 0, "coins=%d" % len(eng.registry.coins))

    out("Scenario 2: REPO_DELETED (repo goes to 404)")
    r = eng.observe(snap("acme/rocket", T0 + 60, status="404"))
    ck.check("repo deletion detected and coin spawned", r and r[0]["status"] == "spawned" and r[0]["loss_type"] == REPO_DELETED,
             "%s %s" % (r[0].get("ticker"), r[0]["loss_type"]) if r else "no event")
    if r and r[0]["status"] == "spawned":
        spawned["del"] = r[0]

    out("Scenario 3: DMCA_TAKEDOWN (repo goes to 451)")
    r = eng.observe(snap("acme/legal", T0 + 120, status=451))
    ck.check("DMCA takedown detected and coin spawned", r and r[0]["status"] == "spawned" and r[0]["loss_type"] == DMCA_TAKEDOWN,
             r[0].get("ticker", r[0]["reason"]) if r else "no event")

    out("Scenario 4: FORCE_PUSH_ORPHAN (non-fast-forward update orphans commits)")
    rewritten = g_main[:3] + hist("x", 2)
    r = eng.observe(snap("acme/engine", T0 + 180, branches={"main": branch(rewritten), "feature": branch(g_feat)}, fls=files(15)))
    fp_events = [x for x in r if x["loss_type"] == FORCE_PUSH_ORPHAN]
    ck.check("force-push orphan detected and coin spawned", fp_events and fp_events[0]["status"] == "spawned",
             fp_events[0].get("ticker", fp_events[0]["reason"]) if fp_events else "no event")
    coin_fp = eng.registry.search(loss_type=FORCE_PUSH_ORPHAN)
    ck.check("genesis records the orphaned commits", coin_fp and coin_fp[0].metadata["lost_commits"] == ["c003", "c004"],
             str(coin_fp[0].metadata["lost_commits"]) if coin_fp else "")

    out("Scenario 5: BRANCH_DELETED (branch removed with unmerged commits)")
    r = eng.observe(snap("acme/tools", T0 + 240, branches={"main": branch(d_main)}, fls=files(18)))
    bd = [x for x in r if x["loss_type"] == BRANCH_DELETED]
    ck.check("branch deletion with unmerged commits spawned a coin", bd and bd[0]["status"] == "spawned",
             bd[0].get("ticker", bd[0]["reason"]) if bd else "no event")

    out("Scenario 6: MASS_DELETION (large drop in lines/files in one fast-forward push)")
    r = eng.observe(snap("acme/docs", T0 + 300, branches={"main": branch(hist("9", 5))}, fls=files(8, 40)))
    md = [x for x in r if x["loss_type"] == MASS_DELETION]
    ck.check("mass deletion spawned a coin", md and md[0]["status"] == "spawned",
             md[0].get("ticker", md[0]["reason"]) if md else "no event")

    out("Scenario 7: duplicate rejection (same loss observed again)")
    before = len(eng.registry.coins)
    eng.observe(snap("acme/rocket", T0 + 330, status="live", branches={"main": branch(base_main)}, fls=files(20)))  # repo reappears
    r = eng.observe(snap("acme/rocket", T0 + 360, status="deleted"))  # deleted again: identical loss identity
    ck.check("identical loss event is not minted twice", r and r[0]["status"] == "rejected" and r[0]["reason"] == "DUPLICATE"
             and len(eng.registry.coins) == before, r[0]["reason"] if r else "no event")

    out("Scenario 8: throwaway / spam repo rejection")
    young_created = T0 + 400 - 2 * DAY
    eng.observe(snap("spam/throwaway", T0 + 400, created=young_created, branches={"main": branch(hist("7", 3))}, fls=files(10)))
    r = eng.observe(snap("spam/throwaway", T0 + 420, status="deleted", created=young_created))
    ck.check("young throwaway repo rejected", r and r[0]["reason"] == "REPO_TOO_YOUNG", r[0]["reason"] if r else "no event")
    eng.observe(snap("spam/tiny", T0 + 430, branches={"main": branch(hist("6", 2))}, fls=files(2, 10)))
    r = eng.observe(snap("spam/tiny", T0 + 440, status="deleted"))
    ck.check("tiny repo (too few lines) rejected", r and r[0]["reason"] == "REPO_TOO_SMALL", r[0]["reason"] if r else "no event")

    out("Scenario 9: rate limits")
    # per-repo cooldown: acme/rocket is recreated with new work, then a different branch is deleted
    rr_main = hist("a", 6)
    eng.observe(snap("acme/rocket", T0 + 500, branches={"main": branch(rr_main), "exp": branch(rr_main + hist("q", 2))}, fls=files(20)))
    # the recreated repo is young? created_at stays OLD, fine. Delete exp branch.
    r = eng.observe(snap("acme/rocket", T0 + 520, branches={"main": branch(rr_main)}, fls=files(20)))
    ck.check("per-repo cooldown blocks a second mint for the same repo too soon",
             r and r[0]["reason"] == "REPO_COOLDOWN", r[0]["reason"] if r else "no event")
    # global limit: cfg allows 6 per day; 5 spawned so far. Add two fresh repos.
    for i, name in enumerate(["org/one", "org/two", "org/six"]):
        eng.observe(snap(name, T0 + 600 + i, branches={"main": branch(hist("m%d" % i, 4))}, fls=files(10)))
    r1 = eng.observe(snap("org/one", T0 + 700, status="deleted"))
    r2 = eng.observe(snap("org/two", T0 + 800, status="deleted"))
    r3 = eng.observe(snap("org/six", T0 + 850, status="deleted"))
    ck.check("sixth coin within the daily global window allowed", r1 and r1[0]["status"] == "spawned", r1[0]["reason"] if r1 else "")
    ck.check("seventh and eighth mints in the window rejected by global rate limit",
             r2 and r3 and r2[0]["reason"] == "GLOBAL_RATE_LIMIT" and r3[0]["reason"] == "GLOBAL_RATE_LIMIT",
             "%s, %s" % (r2[0]["reason"], r3[0]["reason"]) if r2 and r3 else "")

    out("Scenario 10: coin transfers and tamper detection")
    coin = eng.registry.get(spawned["del"]["ticker"])
    owner = coin.owner
    supply = coin.initial_supply
    ok, _ = eng.transfer(coin.ticker, owner, "alice", supply // 4, T0 + 900, "grant")
    ok2, _ = eng.transfer(coin.ticker, "alice", "bob", supply // 10, T0 + 910)
    ck.check("transfers succeed and balances add up", ok and ok2 and coin.balance("alice") == supply // 4 - supply // 10
             and coin.balance("bob") == supply // 10 and sum(coin.balances().values()) == supply,
             "alice=%d bob=%d supply=%d" % (coin.balance("alice"), coin.balance("bob"), supply))
    ok3, why = eng.transfer(coin.ticker, "bob", "alice", supply, T0 + 920)
    ck.check("overspend rejected", not ok3 and why == "insufficient balance", why)
    ck.check("clean chain verifies", coin.verify()[0])
    saved = copy.deepcopy(coin.blocks)
    coin.blocks[1]["transactions"][0]["amount"] += 1
    okv, probs = coin.verify()
    ck.check("edited transfer amount detected", not okv, "; ".join(probs))
    coin.blocks = copy.deepcopy(saved)
    coin.blocks[0]["data"]["loss"]["lines_lost"] += 999
    okv, probs = coin.verify()
    ck.check("edited genesis loss metadata detected", not okv, "; ".join(probs))
    coin.blocks = saved
    ck.check("restored chain verifies again", coin.verify()[0])

    out("Scenario 11: supply scales with code lost and is capped")
    s_small = eng.registry.search(repo="org/one")[0].initial_supply
    s_big = coin.initial_supply
    ck.check("more lost code -> larger supply", s_big > s_small, "rocket=%d one=%d" % (s_big, s_small))
    from .chain import compute_supply
    ck.check("supply cap enforced", compute_supply(10**9, 10**6) == 1_000_000)

    out("Scenario 12: registry search")
    ck.check("search by repo", len(eng.registry.search(repo="acme/rocket")) == 1)
    ck.check("search by ticker", len(eng.registry.search(ticker=coin.ticker.lower())) == 1)
    ck.check("search by loss type", len(eng.registry.search(loss_type=MASS_DELETION)) == 1)
    tickers = [c.ticker for c in eng.registry.coins]
    ck.check("all tickers unique", len(tickers) == len(set(tickers)), ", ".join(tickers))

    out("Scenario 13: safe mode, pause/resume, kill switch")
    later = T0 + 3 * DAY  # past the global window
    eng.observe(snap("org/three", later, branches={"main": branch(hist("t", 4))}, fls=files(10)))
    eng.guard.set_safe_mode(True, later, "demo")
    r = eng.observe(snap("org/three", later + 10, status="deleted"))
    ck.check("safe mode blocks minting", r and r[0]["reason"] == "SAFE_MODE", r[0]["reason"] if r else "")
    eng.guard.set_safe_mode(False, later + 20, "demo")
    eng.observe(snap("org/four", later + 30, branches={"main": branch(hist("u", 4))}, fls=files(10)))
    eng.guard.pause(later + 40, "demo")
    r = eng.observe(snap("org/four", later + 50, status="deleted"))
    ck.check("pause stops processing", r and r[0]["reason"] == "PAUSED", r[0]["reason"] if r else "")
    eng.guard.resume(later + 60, "demo")
    r = eng.observe(snap("org/four", later + 70, status="deleted"))
    ck.check("after resume the loss that happened while paused is detected and minted",
             r and r[0]["status"] == "spawned", r[0].get("ticker", r[0]["reason"]) if r else "no event")
    eng.guard.kill(later + 80, "demo")
    eng.observe(snap("org/five", later + 90, branches={"main": branch(hist("v", 4))}, fls=files(10)))
    r = eng.observe(snap("org/five", later + 100, status="deleted"))
    ck.check("kill switch stops processing", r and r[0]["reason"] == "KILL_SWITCH", r[0]["reason"] if r else "")
    okt, why = eng.transfer(coin.ticker, owner, "alice", 1, later + 110)
    ck.check("kill switch blocks transfers", not okt and why == "KILL_SWITCH", why)
    ck.check("resume after kill switch refused", eng.guard.resume(later + 120) is False)

    out("Scenario 14: audit log")
    okv, bad = eng.audit.verify()
    ck.check("hash-chained audit log verifies", okv, "entries=%d" % len(eng.audit))
    saved_amt = eng.audit.entries[3]["action"]
    eng.audit.entries[3]["action"] = "TAMPERED"
    okv, bad = eng.audit.verify()
    ck.check("audit tampering detected", not okv, "first bad entry=%s" % bad)
    eng.audit.entries[3]["action"] = saved_amt

    stats = eng.registry.stats()
    rejected = {}
    for x in eng.results:
        if x["status"] == "rejected":
            rejected[x["reason"]] = rejected.get(x["reason"], 0) + 1
    out("")
    out("Summary")
    out("  coins spawned: %d across %d repos" % (stats["coins"], stats["repos"]))
    out("  by loss type: %s" % stats["by_loss_type"])
    out("  total simulated supply: %d SIM; total lines lost: %d" % (stats["total_supply"], stats["total_lines_lost"]))
    out("  all chains valid: %s" % stats["all_chains_valid"])
    out("  rejections by reason: %s" % dict(sorted(rejected.items())))
    out("  audit entries: %d, audit chain valid: %s" % (len(eng.audit), eng.audit.verify()[0]))
    out("  demo checks: %d/%d passed" % (ck.steps - ck.failed, ck.steps))
    return {"steps": ck.steps, "failed": ck.failed, "stats": stats, "rejected": rejected,
            "audit_entries": len(eng.audit), "engine": eng}


def main():
    res = run(verbose=True)
    return 0 if res["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
