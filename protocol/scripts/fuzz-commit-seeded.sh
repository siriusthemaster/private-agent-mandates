#!/usr/bin/env sh
# Runs forge tests with the fuzz seed derived from the current commit SHA.
# Usage: sh scripts/fuzz-commit-seeded.sh [extra forge args]
set -eu
if SEED_SHA=$(git rev-parse HEAD 2>/dev/null); then
  :
else
  SEED_SHA=$(find . -type f \( -name '*.sol' -o -name '*.ts' \) -not -path './lib/*' -not -path './node_modules/*' -not -path './out/*' | sort | xargs cat | git hash-object --stdin)
fi
SEED=$(printf '%s' "$SEED_SHA" | cut -c1-16)
echo "commit-seeded fuzz: source=$SEED_SHA seed=0x$SEED"
FOUNDRY_FUZZ_SEED="0x$SEED" forge test --fuzz-seed "0x$SEED" "$@"
