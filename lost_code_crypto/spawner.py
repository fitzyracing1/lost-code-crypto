"""Spins up one isolated simulated coin + mini-chain per approved loss event, and keeps a registry."""
import re
from .audit import sha256_hex
from .chain import MiniChain, compute_supply

LOSS_CODES = {
    "REPO_DELETED": "DEL",
    "DMCA_TAKEDOWN": "DMCA",
    "FORCE_PUSH_ORPHAN": "FP",
    "BRANCH_DELETED": "BR",
    "MASS_DELETION": "MASS",
}


class Spawner:
    def __init__(self, difficulty=3, supply_params=None):
        self.difficulty = difficulty
        self.supply_params = dict(supply_params or {})
        self.registry = Registry()

    def make_ticker(self, event):
        repo_name = event.repo.split("/")[-1]
        base = re.sub(r"[^A-Z0-9]", "", repo_name.upper())[:4] or "LOST"
        code = LOSS_CODES.get(event.loss_type, "LOST")
        candidate = "LC" + base + code
        if candidate not in self.registry.by_ticker:
            return candidate
        # Collision: extend deterministically with fingerprint characters.
        fp = event.fingerprint.upper()
        for n in range(2, len(fp) + 1):
            alt = candidate + fp[:n]
            if alt not in self.registry.by_ticker:
                return alt
        raise RuntimeError("unable to allocate ticker")

    def spawn(self, event, timestamp):
        if event.fingerprint in self.registry.by_fingerprint:
            raise ValueError("loss event already minted")
        ticker = self.make_ticker(event)
        name = "Lost %s %s (%s)" % (event.repo, LOSS_CODES.get(event.loss_type, event.loss_type),
                                    event.fingerprint[:8])
        supply = compute_supply(event.lines_lost, len(event.lost_commits), **self.supply_params)
        metadata = {
            "repo": event.repo,
            "loss_type": event.loss_type,
            "branch": event.branch,
            "before_head": event.before_head,
            "after_head": event.after_head,
            "lost_commits": sorted(event.lost_commits),
            "lost_files": sorted(event.lost_files or []),
            "lines_lost": event.lines_lost,
            "files_lost": event.files_lost,
            "loss_fingerprint": event.fingerprint,
            "observed_at": event.observed_at,
        }
        chain = MiniChain(ticker, name, metadata, supply, timestamp, difficulty=self.difficulty)
        self.registry.add(chain, event)
        return chain


class Registry:
    def __init__(self):
        self.coins = []
        self.by_ticker = {}
        self.by_fingerprint = {}

    def add(self, chain, event):
        self.coins.append(chain)
        self.by_ticker[chain.ticker] = chain
        self.by_fingerprint[event.fingerprint] = chain

    def get(self, ticker):
        return self.by_ticker.get(ticker)

    def search(self, repo=None, ticker=None, loss_type=None):
        out = []
        for c in self.coins:
            m = c.metadata
            if repo is not None and m.get("repo", "").lower() != repo.lower():
                continue
            if ticker is not None and c.ticker != ticker.upper():
                continue
            if loss_type is not None and m.get("loss_type") != loss_type:
                continue
            out.append(c)
        return out

    def stats(self):
        by_type = {}
        by_repo = {}
        total_supply = 0
        total_lines = 0
        for c in self.coins:
            m = c.metadata
            by_type[m["loss_type"]] = by_type.get(m["loss_type"], 0) + 1
            by_repo[m["repo"]] = by_repo.get(m["repo"], 0) + 1
            total_supply += c.initial_supply
            total_lines += int(m.get("lines_lost", 0))
        return {
            "coins": len(self.coins),
            "total_supply": total_supply,
            "total_lines_lost": total_lines,
            "by_loss_type": dict(sorted(by_type.items())),
            "repos": len(by_repo),
            "all_chains_valid": all(c.verify()[0] for c in self.coins),
        }
