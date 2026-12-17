import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DAY = 86400
T0 = 1_760_000_000
OLD = T0 - 400 * DAY


def files(n, lines_each=50, prefix="src/f"):
    return {"%s%03d.py" % (prefix, i): {"digest": "d%03d" % i, "lines": lines_each} for i in range(n)}


def hist(prefix, n, lines=20, start=0):
    return [{"sha": "%s%03d" % (prefix, i), "lines": lines} for i in range(start, start + n)]


def branch(history):
    return {"head": history[-1]["sha"] if history else "", "history": history}


def snap(repo, t, status="live", created=OLD, branches=None, fls=None, default="main"):
    from lost_code_crypto.detector import RepoSnapshot
    return RepoSnapshot(repo=repo, observed_at=t, status=status, created_at=created,
                        branches=branches or {}, files=fls if fls is not None else {}, default_branch=default)
