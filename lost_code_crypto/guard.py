"""Anti-abuse and safety controls for coin spawning."""
from dataclasses import dataclass

DAY = 86400


@dataclass
class GuardConfig:
    min_repo_age_seconds: int = 30 * DAY   # throwaway repos younger than this cannot mint
    min_repo_lines: int = 200              # repos smaller than this cannot mint
    per_repo_cooldown_seconds: int = 7 * DAY
    per_repo_max_per_window: int = 3
    per_repo_window_seconds: int = 30 * DAY
    global_max_per_window: int = 10
    global_window_seconds: int = DAY


class Guard:
    """Decides whether a detected loss event may mint a coin.

    Modes:
      normal     - mints allowed if all anti-abuse checks pass
      safe mode  - detection and logging continue, but no new coins are minted
      paused     - nothing is processed until resume
      killed     - kill switch; permanent for this engine instance, nothing is processed
    """

    def __init__(self, config=None, audit=None):
        self.config = config or GuardConfig()
        self.audit = audit
        self.safe_mode = False
        self.paused = False
        self.killed = False
        self.minted_fingerprints = set()
        self.repo_mint_times = {}
        self.global_mint_times = []

    def _log(self, time, action, details):
        if self.audit is not None:
            self.audit.append(time, action, details)

    # --- operator controls -------------------------------------------------
    def set_safe_mode(self, on, time=0, reason=""):
        if self.killed:
            return False
        self.safe_mode = bool(on)
        self._log(time, "SAFE_MODE_ON" if on else "SAFE_MODE_OFF", {"reason": reason})
        return True

    def pause(self, time=0, reason=""):
        if self.killed:
            return False
        self.paused = True
        self._log(time, "PAUSED", {"reason": reason})
        return True

    def resume(self, time=0, reason=""):
        if self.killed:
            return False
        self.paused = False
        self._log(time, "RESUMED", {"reason": reason})
        return True

    def kill(self, time=0, reason=""):
        self.killed = True
        self._log(time, "KILL_SWITCH", {"reason": reason})
        return True

    def mode(self):
        if self.killed:
            return "killed"
        if self.paused:
            return "paused"
        if self.safe_mode:
            return "safe"
        return "normal"

    # --- decision ----------------------------------------------------------
    def check(self, event, now):
        """Return (allowed, reason). Does not record anything."""
        c = self.config
        repo = event.repo.lower()
        if self.killed:
            return False, "KILL_SWITCH"
        if self.paused:
            return False, "PAUSED"
        if self.safe_mode:
            return False, "SAFE_MODE"
        if event.fingerprint in self.minted_fingerprints:
            return False, "DUPLICATE"
        if event.repo_age_seconds < c.min_repo_age_seconds:
            return False, "REPO_TOO_YOUNG"
        if event.repo_lines_before < c.min_repo_lines:
            return False, "REPO_TOO_SMALL"
        times = self.repo_mint_times.get(repo, [])
        if times and now - times[-1] < c.per_repo_cooldown_seconds:
            return False, "REPO_COOLDOWN"
        if sum(1 for t in times if now - t < c.per_repo_window_seconds) >= c.per_repo_max_per_window:
            return False, "REPO_RATE_LIMIT"
        if sum(1 for t in self.global_mint_times if now - t < c.global_window_seconds) >= c.global_max_per_window:
            return False, "GLOBAL_RATE_LIMIT"
        return True, "OK"

    def record_mint(self, event, now):
        repo = event.repo.lower()
        self.minted_fingerprints.add(event.fingerprint)
        self.repo_mint_times.setdefault(repo, []).append(int(now))
        self.global_mint_times.append(int(now))
