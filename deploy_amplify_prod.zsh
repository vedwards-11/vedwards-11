#!/bin/zsh

emulate -L zsh
set -euo pipefail

SCRIPT_DIR="${0:A:h}"
cd "$SCRIPT_DIR"

die() {
  print -u2 "ERROR: $*"
  exit 1
}

install_deps() {
  if [[ -f package-lock.json ]]; then
    npm ci
  else
    npm install
  fi
}

has_npm_script() {
  node -e 'const s=(require("./package.json").scripts||{}); process.exit(s[process.argv[1]] ? 0 : 1)' "$1"
}

verify_build() {
  for step in lint test build; do
    if has_npm_script "$step"; then
      print "== npm run ${step} =="
      npm run "$step"
    else
      print "== skip npm run ${step} (not defined in package.json) =="
    fi
  done
}

check_clean() {
  local changes
  changes="$(git status --porcelain --untracked-files=all)" || die "Could not check the working tree."
  if [[ -n "$changes" ]]; then
    print -u2 -- "$changes"
    die "Working tree has uncommitted changes. Commit or stash them first."
  fi
}

for executable in git node npm; do
  (( $+commands[$executable] )) || die "$executable is required."
done
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "Script must be inside a Git repository."
[[ -f package.json ]] || die "package.json not found in $SCRIPT_DIR."
[[ "$(git rev-parse --show-toplevel)" == "$SCRIPT_DIR" ]] || die "Script must be in the repository root."
check_clean

print "== 1. Fetch remotes and verify preview-test =="
git fetch origin || die "Could not fetch origin. Check Git remote access."
git checkout preview-test
git pull --ff-only origin preview-test || die "Could not fast-forward preview-test."
[[ "$(git rev-parse HEAD)" == "$(git rev-parse origin/preview-test)" ]] || \
  die "preview-test differs from origin/preview-test; synchronize it before deploying."

print "== 2. Install/verify preview-test build =="
install_deps
verify_build
check_clean

print "== 3. Confirm production deployment =="
print "This merges preview-test into main and pushes main; that may trigger a production deployment."
answer=""
read -r "answer?Continue with production deployment? [y/N] " || answer=""
case "$answer" in
  y|Y) ;;
  *)
    print "Cancelled. Nothing was merged or pushed."
    exit 0
    ;;
esac

print "== 4. Merge origin/preview-test into main =="
git checkout main
git pull --ff-only origin main || die "Could not fast-forward main."
[[ "$(git rev-parse HEAD)" == "$(git rev-parse origin/main)" ]] || \
  die "main differs from origin/main; synchronize it before deploying."
git merge --no-ff --no-edit origin/preview-test || {
  die "Merge failed. Resolve or abort the merge before continuing; nothing was pushed."
}

print "== 5. Lint, test, and build main =="
if git diff --quiet preview-test HEAD -- package.json package-lock.json; then
  :
else
  diff_status=$?
  (( diff_status == 1 )) || die "Could not compare dependency files."
  install_deps
fi
verify_build
check_clean

print "== 6. Push main =="
git push origin main

git checkout preview-test
print ""
print "Done. main was pushed. Check the Amplify console to confirm any production deployment."
