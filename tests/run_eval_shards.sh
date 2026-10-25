#!/bin/sh
# Analyse every file under the given directories in N parallel shards.
# Usage (inside the container):
#   sh tests/run_eval_shards.sh <shards> <outdir> <dir> [<dir> ...]
# Each shard writes <outdir>/shard<N>.log; results are the "MS-" lines.
set -eu
shards="$1"; out="$2"; shift 2
mkdir -p "$out"
find "$@" -type f \( -name '*.exe' -o -name '*.dll' -o -name '*.sys' \) | sort > "$out/files.txt"
i=0
while [ "$i" -lt "$shards" ]; do
  awk -v n="$shards" -v k="$i" 'NR % n == k' "$out/files.txt" > "$out/shard$i.txt"
  # shellcheck disable=SC2046
  ( xargs -d '\n' python main.py analyze --force < "$out/shard$i.txt" > "$out/shard$i.log" 2>&1 ) &
  i=$((i + 1))
done
wait
echo "done: $(grep -h '^  MS-' "$out"/shard*.log | wc -l) analysed"
