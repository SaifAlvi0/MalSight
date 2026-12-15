import hashlib, json, os, stat, time, uuid
from pathlib import Path

SCHEMA_VERSION = "1.0"
GENESIS = "0" * 64


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return sha256_bytes(json.dumps(body, sort_keys=True).encode())


class EvidenceStore:
    def __init__(self, root="data/evidence"):
        self.root = Path(root)
        self.blobs = self.root / "blobs"
        self.log_path = self.root / "log.jsonl"
        self.blobs.mkdir(parents=True, exist_ok=True)
        self.log_path.touch(exist_ok=True)

    def _last_hash(self) -> str:
        last = GENESIS
        with open(self.log_path) as f:
            for line in f:
                if line.strip():
                    last = json.loads(line)["entry_hash"]
        return last

    def add(self, data: bytes, type_: str, source: str, meta: dict = None) -> dict:
        digest = sha256_bytes(data)
        blob = self.blobs / digest
        if not blob.exists():
            blob.write_bytes(data)
            os.chmod(blob, stat.S_IREAD)  # read-only
        entry = {
            "schema_version": SCHEMA_VERSION,
            "id": str(uuid.uuid4()),
            "timestamp": time.time(),
            "type": type_,
            "source": source,  # e.g. "emulator-scripted", "sysmon", "static-extractor"
            "sha256": digest,
            "review_status": "unverified",
            "meta": meta or {},
            "prev_hash": self._last_hash(),
        }
        entry["entry_hash"] = _entry_hash(entry)
        with open(self.log_path, "a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def verify(self) -> list:
        problems, prev = [], GENESIS
        with open(self.log_path) as f:
            for n, line in enumerate(f, 1):
                if not line.strip():
                    continue
                e = json.loads(line)
                if e["prev_hash"] != prev:
                    problems.append(f"line {n}: chain broken")
                if _entry_hash(e) != e["entry_hash"]:
                    problems.append(f"line {n}: entry modified")
                blob = self.blobs / e["sha256"]
                if not blob.exists():
                    problems.append(f"line {n}: artifact missing")
                elif sha256_bytes(blob.read_bytes()) != e["sha256"]:
                    problems.append(f"line {n}: artifact modified")
                prev = e["entry_hash"]
        return problems
