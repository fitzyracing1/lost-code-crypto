# lost-code-crypto

**A local simulation.** Every time GitHub code is verifiably lost, this project spins up a new
*simulated* cryptocurrency with its own mini-blockchain whose genesis block records what was lost.

> Simulation only. No network calls, no real wallets, no private keys, no real payments,
> and no real blockchain or token launches. All balances are simulated units ("SIM").
> Snapshots are plain Python data; nothing here contacts GitHub.

Pure Python 3 standard library. No dependencies.

## Idea

Joshua's idea: "spin up a crypto everytime code is lost on github". Each verified loss
(a deleted repo, a DMCA takedown, commits orphaned by a force-push, a deleted branch with
unmerged work, or a mass deletion) becomes the founding record of its own isolated coin.

## How it works

    snapshots --> CodeLossDetector --> LossEvent (+ fingerprint) --> Guard --> Spawner --> MiniChain
                                            |                        |          |
                                            +-------- AuditLog <-----+----------+

### detector.py - code-loss detector
- Keeps the last RepoSnapshot per repo: status (live, deleted/404, takedown/451),
  branches with commit history, default-branch files (digest + line count), creation time.
- Detects:
  - REPO_DELETED: live repo becomes deleted / 404.
  - DMCA_TAKEDOWN: live repo becomes 451 / takedown.
  - FORCE_PUSH_ORPHAN: non-fast-forward branch update; commits from the old head that are no
    longer reachable from any branch are orphaned. Commits still kept on another branch are not a loss.
  - BRANCH_DELETED: a non-default branch disappears with commits not reachable elsewhere
    (a branch deleted after merging is not a loss).
  - MASS_DELETION: a fast-forward push on the default branch drops at least 50% and 100 lines,
    or at least 50% and 5 files (thresholds configurable).
- Loss fingerprint: SHA-256 over a canonical JSON identity (repo lower-cased, loss type, branch,
  before/after heads, sorted lost commits, and lost paths for mass deletions). Observation time is
  excluded, so the same loss seen again (e.g. delete, recreate, delete) gets the same fingerprint.

### guard.py - anti-abuse and safety
Defaults (all configurable via GuardConfig):
- Minimum repo age: 30 days; minimum repo size: 200 lines (blocks throwaway farming repos).
- Per-repo cooldown: 7 days between mints; per-repo cap: 3 mints per 30 days.
- Global cap: 10 mints per day.
- Duplicate fingerprints are never minted twice.
- Safe mode (detect and log, mint nothing), pause/resume (processing stops; the loss is still
  found after resume because paused snapshots do not advance stored state), and a permanent
  kill switch that also blocks transfers.
- A rejected event is not marked as minted, so an event blocked only by safe mode can be
  resubmitted later.

### audit.py - hash-chained audit log
Append-only entries {index, time, action, details, prev_hash, hash}, each hashed with SHA-256
over canonical JSON. verify() detects edited, deleted, reordered, or re-hashed entries.
Optionally mirrored to a JSONL file.

### chain.py - simulated mini-blockchain
- Genesis block stores the coin info and the lost-code metadata: repo, loss type, branch,
  before/after heads, lost commits, lost files, lines/files lost, loss fingerprint, timestamp.
- Initial supply = 1000 + 1 per line lost + 50 per lost commit, capped at 1,000,000 SIM,
  issued to owner:<repo>.
- Accounts, transfers (integer, positive, sufficient balance, no self-transfer), pending-aware
  balance checks, deterministic simulated mining (lowest nonce whose SHA-256 meets the difficulty).
- verify() checks block hashes, difficulty, links, indices, transaction validity, overspends,
  and supply conservation, so edited transactions, edited genesis metadata, removed blocks, and
  injected overspends are detected.

### spawner.py - coin spawner and registry
- Ticker: LC + up to 4 alphanumeric chars of the repo name + loss code
  (DEL, DMCA, FP, BR, MASS); collisions are resolved deterministically with fingerprint characters.
- Name: Lost <repo> <code> (<fingerprint prefix>).
- Registry: lookup by ticker; search(repo=, ticker=, loss_type=); stats() with coin count,
  total supply, lines lost, counts by loss type, repo count, and whether all chains verify.

### engine.py - LostCodeEngine
Feeds snapshots through detection, guard, and spawning, and routes transfers so safety modes apply.

## Run

    python3 demo.py                                  # or: python3 -m lost_code_crypto
    python3 -m unittest discover -s tests -v

The demo is deterministic and walks through: all five loss types, duplicate rejection,
throwaway-repo rejection (too young / too small), per-repo cooldown, global rate limit,
transfers, overspend rejection, tamper detection, supply scaling and cap, registry search,
safe mode, pause/resume, kill switch, and audit log verification and tamper detection.

## Limitations

- Works from snapshots supplied by the caller; it does not fetch GitHub itself.
- If a repo is deleted and restored entirely while paused, that loss is not seen.
- Removing the default branch from a live repo is not treated as a branch deletion.
- Not a real currency and not financial advice.

## License

MIT (c) 2026 Joshua Almeida
