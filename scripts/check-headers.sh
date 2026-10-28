#!/usr/bin/env bash
# Every Rust source file starts with the Outline Apache-2.0 header (AGENTS.md).
# Usage: scripts/check-headers.sh [root]   exits 1 and lists offenders.
set -euo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
expected="// Copyright 2026 The Outline Authors"
status=0
while IFS= read -r -d '' f; do
  if [ "$(head -n1 "$f")" != "$expected" ]; then
    echo "missing license header: ${f#"$root"/}" >&2
    status=1
  fi
done < <(find "$root/crates" -name '*.rs' -not -path '*/target/*' -print0)
exit $status
