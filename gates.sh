#!/bin/bash
# usage: gates.sh <pr-number>  (run inside move-pro, on PR branch)
export PATH=$HOME/.bun/bin:$PATH
n=$1; base=$(git merge-base origin/main HEAD); head=$(git rev-parse HEAD)
gh pr view $n --json body --jq .body > /tmp/body_$n.md
r(){ echo "--- $*"; "$@" > /tmp/g.out 2>&1; rc=$?; tail -2 /tmp/g.out; echo "rc=$rc"; }
r env BASE_SHA=$base HEAD_SHA=$head bun run scripts/check-state-sync.ts
r env BASE_SHA=$base HEAD_SHA=$head PR_BODY="$(cat /tmp/body_$n.md)" bun run scripts/check-execution-roadmap.ts --range
r bun run scripts/check-execution-roadmap.ts
r node scripts/check-roadmap.mjs
r bun run scripts/check-docs-hygiene.ts
r bun run scripts/check-docs-budget.ts
r bun run scripts/check-system-state.ts
r bun run scripts/check-migration-order.ts
r node tools/doc-gate/doc-gate.mjs --base $base --head $head --body-file /tmp/body_$n.md
r bunx biome check --diagnostic-level=error $(git diff --name-only --diff-filter=AM $base $head | grep -E '\.(ts|tsx|js|mjs|json)$')
