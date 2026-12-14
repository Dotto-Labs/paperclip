#!/usr/bin/env bash
# Dotto fork: the packaging steps scripts/release.sh performs after `pnpm build`, which the managed
# git-ref install (`paperclipai install --ref`) skips. Run from the server build when
# PAPERCLIP_BUILD_UI_DIST=1 so a git-ref install produces complete packages.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
bash "$REPO_ROOT/scripts/prepare-server-ui-dist.sh"
# Every publishable package that lists "skills" in its files gets a copy of the repo skills.
for pkg_dir in server $(cd "$REPO_ROOT" && ls -d packages/adapters/*/); do
  pkg_dir="${pkg_dir%/}"
  [ -f "$REPO_ROOT/$pkg_dir/package.json" ] || continue
  # Skip packages that keep their own skills in git (e.g. hermes).
  if [ -n "$(cd "$REPO_ROOT" && git ls-files "$pkg_dir/skills" 2>/dev/null | head -1)" ]; then continue; fi
  if node -e 'process.exit((require(process.argv[1]).files||[]).includes("skills")?0:1)' "$REPO_ROOT/$pkg_dir/package.json"; then
    rm -rf "$REPO_ROOT/$pkg_dir/skills"
    cp -r "$REPO_ROOT/skills" "$REPO_ROOT/$pkg_dir/skills"
  fi
done
echo "  -> Dotto bundle prepared (ui-dist, skills)"
