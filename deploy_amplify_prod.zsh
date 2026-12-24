emulate -L zsh
set -euo pipefail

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

git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "Run this script from inside the Git repository."
[[ -z "$(git status --porcelain)" ]] || die "Working tree has uncommitted changes. Commit or stash them first."

print "== 1. Fetch remotes and verify preview-test =="
git fetch origin
git checkout preview-test
git pull --ff-only origin preview-test || die "Could not fast-forward preview-test."

print "== 2. Install/verify preview-test build =="
verify_build

print "== 3. Confirm production deployment =="
print "Pushing main starts the Git-triggered Amplify build for the production environment."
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
git merge --no-ff --no-edit origin/preview-test || {
  git merge --abort || true
  git checkout preview-test
  die "Merge failed. Merge aborted and nothing was pushed."
}

print "== 5. Lint, test, and build main =="
git diff --quiet preview-test HEAD -- package.json package-lock.json || install_deps
verify_build

print "== 6. Push main =="
git push origin main

git checkout preview-test
print ""
print "Done. main was pushed, and Amplify builds the production environment from it."
print "Check the production deployment in the Amplify console."
