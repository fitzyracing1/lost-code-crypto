"""A simulated mini-blockchain for one spun-up coin. Entirely local; no keys, no network."""
from .audit import canonical, sha256_hex

GENESIS_PREV = "0" * 64
UNIT = "SIM"  # simulated units only


class ChainError(Exception):
    pass


def compute_supply(lines_lost, commits_lost, base=1000, per_line=1, per_commit=50, cap=1_000_000):
    raw = base + per_line * max(0, int(lines_lost)) + per_commit * max(0, int(commits_lost))
    return max(base, min(cap, raw))


class MiniChain:
    def __init__(self, ticker, name, metadata, supply, timestamp, difficulty=3, owner=None):
        if not (0 <= difficulty <= 5):
            raise ValueError("difficulty must be between 0 and 5")
        self.ticker = ticker
        self.name = name
        self.difficulty = difficulty
        self.owner = owner or ("owner:" + metadata.get("repo", "unknown"))
        self.blocks = []
        self.pending = []
        genesis = {
            "index": 0,
            "timestamp": int(timestamp),
            "prev_hash": GENESIS_PREV,
            "transactions": [{"type": "issue", "from": None, "to": self.owner, "amount": int(supply)}],
            "data": {"coin": {"ticker": ticker, "name": name, "unit": UNIT, "initial_supply": int(supply)},
                     "loss": dict(metadata)},
        }
        self._seal(genesis)
        self.blocks.append(genesis)

    # --- block helpers -----------------------------------------------------
    @staticmethod
    def block_hash(block):
        body = {k: v for k, v in block.items() if k != "hash"}
        return sha256_hex(canonical(body))

    def _seal(self, block):
        """Deterministic simulated mining: find the lowest nonce meeting the difficulty."""
        target = "0" * self.difficulty
        nonce = 0
        while True:
            block["nonce"] = nonce
            h = self.block_hash(block)
            if h.startswith(target):
                block["hash"] = h
                return nonce
            nonce += 1

    @property
    def initial_supply(self):
        return self.blocks[0]["transactions"][0]["amount"]

    @property
    def metadata(self):
        return self.blocks[0]["data"]["loss"]

    # --- ledger ------------------------------------------------------------
    def balances(self, include_pending=False):
        bal = {}
        blocks = list(self.blocks)
        txs = [t for b in blocks for t in b["transactions"]]
        if include_pending:
            txs += self.pending
        for t in txs:
            if t["from"] is not None:
                bal[t["from"]] = bal.get(t["from"], 0) - t["amount"]
            bal[t["to"]] = bal.get(t["to"], 0) + t["amount"]
        return bal

    def balance(self, account):
        return self.balances().get(account, 0)

    def accounts(self):
        return sorted(a for a, v in self.balances().items())

    def transfer(self, sender, recipient, amount, timestamp, memo=""):
        if isinstance(amount, bool) or not isinstance(amount, int):
            raise ChainError("amount must be an integer")
        if amount <= 0:
            raise ChainError("amount must be positive")
        if not sender or not recipient:
            raise ChainError("sender and recipient are required")
        if sender == recipient:
            raise ChainError("sender and recipient must differ")
        if self.balances(include_pending=True).get(sender, 0) < amount:
            raise ChainError("insufficient balance")
        tx = {"type": "transfer", "from": sender, "to": recipient, "amount": amount, "memo": str(memo)}
        self.pending.append(tx)
        return tx

    def mine(self, timestamp, miner="sim-miner"):
        """Seal pending transfers into a new block. Returns the block."""
        block = {
            "index": len(self.blocks),
            "timestamp": int(timestamp),
            "prev_hash": self.blocks[-1]["hash"],
            "transactions": list(self.pending),
            "data": {"miner": miner},
        }
        self._seal(block)
        self.blocks.append(block)
        self.pending = []
        return block

    # --- verification ------------------------------------------------------
    def verify(self):
        """Return (ok, problems). Detects edited blocks, broken links, bad proof, and ledger violations."""
        problems = []
        target = "0" * self.difficulty
        bal = {}
        supply = None
        for i, b in enumerate(self.blocks):
            if b.get("index") != i:
                problems.append("block %d: bad index" % i)
            if self.block_hash(b) != b.get("hash"):
                problems.append("block %d: hash mismatch (tampered)" % i)
            if not str(b.get("hash", "")).startswith(target):
                problems.append("block %d: difficulty not met" % i)
            expected_prev = GENESIS_PREV if i == 0 else self.blocks[i - 1].get("hash")
            if b.get("prev_hash") != expected_prev:
                problems.append("block %d: broken link to previous block" % i)
            for t in b.get("transactions", []):
                amt = t.get("amount")
                if isinstance(amt, bool) or not isinstance(amt, int) or amt <= 0:
                    problems.append("block %d: invalid amount" % i)
                    continue
                if i == 0:
                    if t.get("type") != "issue" or supply is not None:
                        problems.append("genesis: invalid issuance")
                    supply = amt
                elif t.get("type") != "transfer" or t.get("from") is None:
                    problems.append("block %d: invalid transaction type" % i)
                    continue
                if t.get("from") is not None:
                    if bal.get(t["from"], 0) < amt:
                        problems.append("block %d: overspend by %s" % (i, t["from"]))
                    bal[t["from"]] = bal.get(t["from"], 0) - amt
                bal[t["to"]] = bal.get(t["to"], 0) + amt
        if supply is not None and sum(bal.values()) != supply:
            problems.append("supply not conserved")
        if any(v < 0 for v in bal.values()):
            problems.append("negative balance")
        return (not problems), problems

    def summary(self):
        ok, _ = self.verify()
        return {"ticker": self.ticker, "name": self.name, "supply": self.initial_supply,
                "blocks": len(self.blocks), "accounts": len(self.accounts()), "valid": ok,
                "repo": self.metadata.get("repo"), "loss_type": self.metadata.get("loss_type")}
