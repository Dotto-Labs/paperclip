#!/usr/bin/env bash
# Dotto fork: the packaging steps scripts/release.sh performs after `pnpm build`, which the managed
# git-ref install (`paperclipai install --ref`) skips. Run from the server build when
# PAPERCLIP_BUILD_UI_DIST=1 so a git-ref install produces complete packages.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
bash "$REPO_ROOT/scripts/prepare-server-ui-dist.sh"
for pkg_dir in server packages/adapters/claude-local packages/adapters/codex-local; do
  rm -rf "$REPO_ROOT/$pkg_dir/skills"
  cp -r "$REPO_ROOT/skills" "$REPO_ROOT/$pkg_dir/skills"
done
echo "  -> Dotto bundle prepared (ui-dist, skills)"
