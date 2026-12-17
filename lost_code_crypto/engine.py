"""Ties detector, guard, spawner and audit log together."""
from .audit import AuditLog
from .detector import CodeLossDetector, LossEvent
from .guard import Guard
from .spawner import Spawner


class LostCodeEngine:
    def __init__(self, guard_config=None, difficulty=3, audit_path=None, detector=None, supply_params=None):
        self.audit = AuditLog(audit_path)
        self.detector = detector or CodeLossDetector()
        self.guard = Guard(guard_config, audit=self.audit)
        self.spawner = Spawner(difficulty=difficulty, supply_params=supply_params)
        self.results = []  # every processed event outcome

    @property
    def registry(self):
        return self.spawner.registry

    def observe(self, snapshot):
        """Feed a snapshot. Returns a list of outcome dicts for each detected loss event."""
        repo = snapshot["repo"] if isinstance(snapshot, dict) else snapshot.repo
        when = snapshot["observed_at"] if isinstance(snapshot, dict) else snapshot.observed_at
        if self.guard.killed or self.guard.paused:
            reason = "KILL_SWITCH" if self.guard.killed else "PAUSED"
            self.audit.append(when, "SNAPSHOT_IGNORED", {"repo": repo, "reason": reason})
            return [{"repo": repo, "status": "ignored", "reason": reason}]
        events = self.detector.observe(snapshot)
        self.audit.append(when, "SNAPSHOT", {"repo": repo, "events_detected": len(events)})
        return [self.process_event(e) for e in events]

    def process_event(self, event):
        now = event.observed_at
        fp = event.fingerprint or event.compute_fingerprint()
        self.audit.append(now, "LOSS_DETECTED", {"repo": event.repo, "loss_type": event.loss_type,
                                                 "fingerprint": fp, "lines_lost": event.lines_lost,
                                                 "lost_commits": len(event.lost_commits)})
        if fp in self.guard.minted_fingerprints:
            return self._reject(event, "DUPLICATE")
        allowed, reason = self.guard.check(event, now)
        if not allowed:
            return self._reject(event, reason)
        chain = self.spawner.spawn(event, now)
        self.guard.record_mint(event, now)
        self.audit.append(now, "COIN_SPAWNED", {"repo": event.repo, "loss_type": event.loss_type,
                                                "fingerprint": fp, "ticker": chain.ticker,
                                                "supply": chain.initial_supply,
                                                "genesis_hash": chain.blocks[0]["hash"]})
        out = {"repo": event.repo, "loss_type": event.loss_type, "fingerprint": fp, "status": "spawned",
               "reason": "OK", "ticker": chain.ticker, "supply": chain.initial_supply}
        self.results.append(out)
        return out

    def _reject(self, event, reason):
        self.audit.append(event.observed_at, "MINT_REJECTED", {"repo": event.repo, "loss_type": event.loss_type,
                                                               "fingerprint": event.fingerprint, "reason": reason})
        out = {"repo": event.repo, "loss_type": event.loss_type, "fingerprint": event.fingerprint,
               "status": "rejected", "reason": reason}
        self.results.append(out)
        return out

    # transfers go through the engine so safety modes apply
    def transfer(self, ticker, sender, recipient, amount, timestamp, memo=""):
        if self.guard.killed:
            self.audit.append(timestamp, "TRANSFER_REJECTED", {"ticker": ticker, "reason": "KILL_SWITCH"})
            return False, "KILL_SWITCH"
        if self.guard.paused:
            self.audit.append(timestamp, "TRANSFER_REJECTED", {"ticker": ticker, "reason": "PAUSED"})
            return False, "PAUSED"
        chain = self.registry.get(ticker)
        if chain is None:
            return False, "UNKNOWN_COIN"
        try:
            chain.transfer(sender, recipient, amount, timestamp, memo)
        except Exception as exc:  # ChainError
            self.audit.append(timestamp, "TRANSFER_REJECTED", {"ticker": ticker, "reason": str(exc)})
            return False, str(exc)
        block = chain.mine(timestamp)
        self.audit.append(timestamp, "TRANSFER", {"ticker": ticker, "from": sender, "to": recipient,
                                                   "amount": amount, "block": block["index"]})
        return True, "OK"
