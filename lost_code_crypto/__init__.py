"""lost-code-crypto: local simulation that spins up a simulated coin for each GitHub code-loss event.

Simulation only. No network calls, no real wallets, no real payments, no on-chain launches.
"""
from .audit import AuditLog
from .detector import CodeLossDetector, LossEvent, RepoSnapshot, BranchState, LOSS_TYPES
from .guard import Guard, GuardConfig
from .chain import MiniChain
from .spawner import Spawner, Registry
from .engine import LostCodeEngine

__version__ = "0.1.0"
__all__ = [
    "AuditLog", "CodeLossDetector", "LossEvent", "RepoSnapshot", "BranchState", "LOSS_TYPES",
    "Guard", "GuardConfig", "MiniChain", "Spawner", "Registry", "LostCodeEngine",
]
