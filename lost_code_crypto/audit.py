"""Append-only, hash-chained audit log (in memory, optionally mirrored to a JSONL file)."""
import hashlib
import json

GENESIS_HASH = "0" * 64


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path=None):
        self.entries = []
        self.path = path

    def append(self, time, action, details=None):
        prev = self.entries[-1]["hash"] if self.entries else GENESIS_HASH
        entry = {
            "index": len(self.entries),
            "time": int(time),
            "action": str(action),
            "details": details or {},
            "prev_hash": prev,
        }
        entry["hash"] = sha256_hex(canonical(entry))
        self.entries.append(entry)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(canonical(entry) + "\n")
        return entry

    def verify(self):
        """Return (ok, first_bad_index_or_None)."""
        prev = GENESIS_HASH
        for i, e in enumerate(self.entries):
            body = {k: v for k, v in e.items() if k != "hash"}
            if e.get("index") != i or e.get("prev_hash") != prev or sha256_hex(canonical(body)) != e.get("hash"):
                return False, i
            prev = e["hash"]
        return True, None

    def actions(self):
        return [e["action"] for e in self.entries]

    def __len__(self):
        return len(self.entries)
