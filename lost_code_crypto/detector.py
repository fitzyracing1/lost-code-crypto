"""Code-loss detector: compares successive repo snapshots and reports verified loss events.

Snapshots are plain data (normally built from GitHub API/webhook payloads by a caller).
This module never touches the network.
"""
from dataclasses import dataclass, field, asdict
from .audit import canonical, sha256_hex

REPO_DELETED = "REPO_DELETED"
DMCA_TAKEDOWN = "DMCA_TAKEDOWN"
FORCE_PUSH_ORPHAN = "FORCE_PUSH_ORPHAN"
BRANCH_DELETED = "BRANCH_DELETED"
MASS_DELETION = "MASS_DELETION"
LOSS_TYPES = (REPO_DELETED, DMCA_TAKEDOWN, FORCE_PUSH_ORPHAN, BRANCH_DELETED, MASS_DELETION)

LIVE, DELETED, TAKEDOWN = "live", "deleted", "takedown"
_STATUS_ALIASES = {
    "live": LIVE, "ok": LIVE, "200": LIVE,
    "deleted": DELETED, "404": DELETED, "gone": DELETED,
    "takedown": TAKEDOWN, "dmca": TAKEDOWN, "451": TAKEDOWN,
}


def normalize_status(status):
    key = str(status).strip().lower()
    if key not in _STATUS_ALIASES:
        raise ValueError("unknown repo status: %r" % (status,))
    return _STATUS_ALIASES[key]


@dataclass
class BranchState:
    head: str
    """History of the branch, oldest first: [{"sha": str, "lines": int}, ...]. Last item is head."""
    history: list = field(default_factory=list)

    def shas(self):
        return [c["sha"] for c in self.history]

    def to_dict(self):
        return {"head": self.head, "history": [dict(c) for c in self.history]}

    @classmethod
    def from_dict(cls, d):
        hist = [{"sha": str(c["sha"]), "lines": int(c.get("lines", 0))} for c in d.get("history", [])]
        head = d.get("head") or (hist[-1]["sha"] if hist else "")
        return cls(head=str(head), history=hist)


@dataclass
class RepoSnapshot:
    repo: str
    observed_at: int
    status: str = LIVE
    created_at: int = 0
    branches: dict = field(default_factory=dict)   # name -> BranchState
    files: dict = field(default_factory=dict)      # path -> {"digest": str, "lines": int} (default branch)
    default_branch: str = "main"

    def __post_init__(self):
        self.status = normalize_status(self.status)
        self.observed_at = int(self.observed_at)
        self.created_at = int(self.created_at)
        self.branches = {k: (v if isinstance(v, BranchState) else BranchState.from_dict(v))
                         for k, v in self.branches.items()}

    @property
    def line_count(self):
        return sum(int(f.get("lines", 0)) for f in self.files.values())

    @property
    def file_count(self):
        return len(self.files)

    @property
    def age_seconds(self):
        return max(0, self.observed_at - self.created_at)

    def all_commits(self):
        seen = {}
        for b in self.branches.values():
            for c in b.history:
                seen[c["sha"]] = int(c.get("lines", 0))
        return seen

    def to_dict(self):
        return {
            "repo": self.repo, "observed_at": self.observed_at, "status": self.status,
            "created_at": self.created_at, "default_branch": self.default_branch,
            "branches": {k: v.to_dict() for k, v in sorted(self.branches.items())},
            "files": {k: dict(v) for k, v in sorted(self.files.items())},
        }

    @classmethod
    def from_dict(cls, d):
        return cls(**{k: d[k] for k in d if k in cls.__dataclass_fields__})


@dataclass
class LossEvent:
    repo: str
    loss_type: str
    observed_at: int
    branch: str = ""
    before_head: str = ""
    after_head: str = ""
    lost_commits: list = field(default_factory=list)
    lines_lost: int = 0
    files_lost: int = 0
    repo_age_seconds: int = 0
    repo_lines_before: int = 0
    fingerprint: str = ""
    lost_files: list = field(default_factory=list)

    def canonical_identity(self):
        """Identity of the loss itself; excludes observation time so replays dedupe."""
        ident = {
            "repo": self.repo.lower(),
            "loss_type": self.loss_type,
            "branch": self.branch,
            "before_head": self.before_head,
            "after_head": self.after_head,
            "lost_commits": sorted(self.lost_commits),
        }
        if self.loss_type == MASS_DELETION:
            ident["lost_files"] = sorted(self.lost_files or [])
        return ident

    def compute_fingerprint(self):
        self.fingerprint = sha256_hex("lost-code-v1|" + canonical(self.canonical_identity()))
        return self.fingerprint

    def to_dict(self):
        return asdict(self)


def _lost_lines(commits, shas):
    return sum(int(commits.get(s, 0)) for s in shas)


class CodeLossDetector:
    """Keeps the last snapshot per repo and emits loss events on changes."""

    def __init__(self, mass_line_fraction=0.5, mass_min_lines=100, mass_file_fraction=0.5, mass_min_files=5):
        self.snapshots = {}
        self.mass_line_fraction = mass_line_fraction
        self.mass_min_lines = mass_min_lines
        self.mass_file_fraction = mass_file_fraction
        self.mass_min_files = mass_min_files

    def observe(self, snap):
        if isinstance(snap, dict):
            snap = RepoSnapshot.from_dict(snap)
        key = snap.repo.lower()
        prev = self.snapshots.get(key)
        events = [] if prev is None else self.compare(prev, snap)
        # Keep last live snapshot's content if repo disappears with no content, so a later
        # re-observation still has the prior state.
        self.snapshots[key] = snap
        for e in events:
            e.compute_fingerprint()
        return events

    def compare(self, old, new):
        events = []
        if old.status != LIVE:
            return events  # already gone; nothing new can be lost from it
        age = old.age_seconds
        base = dict(repo=old.repo, observed_at=new.observed_at, repo_age_seconds=age,
                    repo_lines_before=old.line_count)
        if new.status in (DELETED, TAKEDOWN):
            commits = old.all_commits()
            events.append(LossEvent(
                loss_type=REPO_DELETED if new.status == DELETED else DMCA_TAKEDOWN,
                branch="", before_head=old.branches.get(old.default_branch, BranchState("")).head,
                lost_commits=sorted(commits), lines_lost=old.line_count,
                files_lost=old.file_count, **base))
            return events

        old_all = old.all_commits()
        new_all = new.all_commits()
        reachable_after = set(new_all)

        for name in sorted(old.branches):
            ob = old.branches[name]
            if name not in new.branches:
                if name == old.default_branch:
                    continue  # default branch renamed/removed is not treated as a branch deletion
                lost = sorted(s for s in ob.shas() if s not in reachable_after)
                if lost:
                    events.append(LossEvent(
                        loss_type=BRANCH_DELETED, branch=name, before_head=ob.head,
                        lost_commits=lost, lines_lost=_lost_lines(old_all, lost), **base))
                continue
            nb = new.branches[name]
            if ob.head == nb.head or not ob.head:
                continue
            new_hist = nb.shas()
            if ob.head in new_hist:
                # fast-forward: check for a mass deletion on the default branch
                if name == old.default_branch:
                    ev = self._mass_deletion(old, new, name, ob, nb, base)
                    if ev:
                        events.append(ev)
                continue
            # non-fast-forward: old head is not an ancestor in the new history
            lost = sorted(s for s in ob.shas() if s not in reachable_after)
            if lost:
                events.append(LossEvent(
                    loss_type=FORCE_PUSH_ORPHAN, branch=name, before_head=ob.head, after_head=nb.head,
                    lost_commits=lost, lines_lost=_lost_lines(old_all, lost), **base))
        return events

    def _mass_deletion(self, old, new, name, ob, nb, base):
        lb, la = old.line_count, new.line_count
        fb, fa = old.file_count, new.file_count
        line_drop = lb - la
        file_drop = fb - fa
        big_lines = line_drop >= self.mass_min_lines and lb > 0 and line_drop / lb >= self.mass_line_fraction
        big_files = file_drop >= self.mass_min_files and fb > 0 and file_drop / fb >= self.mass_file_fraction
        if not (big_lines or big_files):
            return None
        lost_files = sorted(p for p in old.files if p not in new.files)
        return LossEvent(
            loss_type=MASS_DELETION, branch=name, before_head=ob.head, after_head=nb.head,
            lost_commits=[nb.head] if nb.head else [], lines_lost=max(0, line_drop),
            files_lost=max(0, file_drop), lost_files=lost_files, **base)

