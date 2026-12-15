import json
import sys
from pathlib import Path


def summarize(root: Path):
    log_path = root / "log.jsonl"
    print(f"\n=== {root} ===")
    if not log_path.is_file():
        print("ERROR: evidence log not found")
        return
    for n, line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            e = json.loads(line)
            print(f"  {e['type']:<14} {e['source']:<18} {e['sha256'][:16]}")
        except (ValueError, KeyError, TypeError) as exc:
            print(f"  ERROR at line {n}: {exc}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python -m llmlab.evidence.summary RUN_DIR [RUN_DIR ...]")
        raise SystemExit(1)
    for arg in sys.argv[1:]:
        summarize(Path(arg))


if __name__ == "__main__":
    main()
