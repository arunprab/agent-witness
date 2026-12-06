"""Hash-chained, append-only JSONL, with an optional HMAC signature per record.

Vendored from agent-trace/lib/chain.py and extended:
  * `append(path, record, key=None)` adds `sig = HMAC-SHA256(key, hash)` when a key is given.
  * `verify(path, key=None)` checks the signatures when a key is given.
  * the tail is read from the end of the file, so appends stay O(1) on long logs.

    hash = sha256(prev_hash + canonical_json(record without "hash"/"sig"))

Editing, deleting or reordering any line breaks every hash after it. Without a key, anyone
who can rewrite the whole file can rebuild a valid chain. With a key held only by the
collector, they cannot. Deleting a whole file is not detectable here (see README).
Python 3.9 compatible, stdlib only.
"""
import fcntl
import hashlib
import hmac
import json
import os
import sys

GENESIS = "0" * 64
_NOT_HASHED = ("hash", "sig")


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_hash(prev_hash, record):
    body = {k: v for k, v in record.items() if k not in _NOT_HASHED}
    return hashlib.sha256((prev_hash + canonical(body)).encode("utf-8")).hexdigest()


def sign(key, record_hash_hex):
    return hmac.new(key, record_hash_hex.encode("ascii"), hashlib.sha256).hexdigest()


def _last_line(f, size):
    block = 65536
    while True:
        start = max(0, size - block)
        f.seek(start)
        data = f.read(size - start).rstrip(b"\n")
        idx = data.rfind(b"\n")
        if idx != -1 or start == 0:
            return data[idx + 1:]
        block *= 2


def _tail_state(f):
    f.seek(0, 2)
    size = f.tell()
    if size == 0:
        return GENESIS, 0
    last = _last_line(f, size)
    if not last.strip():
        return GENESIS, 0
    rec = json.loads(last)
    return rec["hash"], rec["seq"] + 1


def append(path, record, key=None):
    """Append one record under an exclusive lock so concurrent writers keep one chain."""
    with open(path, "a+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            prev, seq = _tail_state(f)
            record = dict(record, seq=seq, prev_hash=prev)
            record["hash"] = record_hash(prev, record)
            if key:
                record["sig"] = sign(key, record["hash"])
            f.write((canonical(record) + "\n").encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
    return record


def read_all(path, tolerant=False):
    """[(line_no, record)]. If tolerant, lines that are not a JSON object are skipped instead
    of raising; verify() still reports them, so tampering is not hidden by skipping."""
    records = []
    with open(path, "r", encoding="utf-8", errors="replace" if tolerant else "strict") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                if tolerant:
                    continue
                raise
            if tolerant and not isinstance(rec, dict):
                continue
            records.append((n, rec))
    return records


def verify(path, key=None):
    """Return (ok, message). On failure, names the first bad line."""
    prev = GENESIS
    expected_seq = 0
    try:
        for n, rec in read_all(path):
            if rec.get("seq") != expected_seq:
                return False, "line %d: seq %r, expected %d (line removed or reordered)" % (
                    n, rec.get("seq"), expected_seq)
            if rec.get("prev_hash") != prev:
                return False, "line %d: prev_hash does not match the previous record" % n
            if record_hash(prev, rec) != rec.get("hash"):
                return False, "line %d: content does not match its hash (record edited)" % n
            if key:
                sig = rec.get("sig")
                if not sig or not hmac.compare_digest(sig, sign(key, rec["hash"])):
                    return False, "line %d: missing or invalid signature (chain rebuilt without the key?)" % n
            prev = rec["hash"]
            expected_seq += 1
    except (ValueError, KeyError) as e:
        return False, "unparseable record: %s" % e
    note = "signatures checked" if key else "signatures not checked"
    return True, "%d records, chain intact (%s)" % (expected_seq, note)


if __name__ == "__main__":
    ok, msg = verify(sys.argv[1])
    print(("OK: " if ok else "FAIL: ") + msg)
    sys.exit(0 if ok else 1)
