#!/usr/bin/env sh
# Stop tracking Anvil state dumps in Git while keeping local backups.
#   1. copies every anvil-state*.json into ./local-backups/anvil/<timestamp>/ (git-ignored)
#   2. runs `git rm --cached` on them (the working-tree files are left untouched)
# Nothing is deleted and history is NOT rewritten; run `git filter-repo` separately
# (it changes every commit hash) only if you decide the dumps must leave history too.
set -eu
cd "$(git rev-parse --show-toplevel)"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
dest="local-backups/anvil/$stamp"
files="$(git ls-files | grep -E '(^|/)anvil-state[^/]*\.json$' || true)"
if [ -z "$files" ]; then echo "No tracked anvil-state files."; exit 0; fi
mkdir -p "$dest"
echo "$files" | while IFS= read -r f; do
  mkdir -p "$dest/$(dirname "$f")"
  cp -p "$f" "$dest/$f"
  git rm --cached --quiet -- "$f"
  echo "untracked: $f  (backup: $dest/$f)"
done
grep -qx 'local-backups/' .gitignore 2>/dev/null || echo 'local-backups/' >> .gitignore
echo "Done. Review with 'git status', then commit."
