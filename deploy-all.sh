#!/usr/bin/env bash

set -Eeuo pipefail

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

APP_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR"

# Require an explicit account to avoid deploying to the wrong project.
EXPECTED_ACCOUNT="${EXPECTED_ACCOUNT:?Set EXPECTED_ACCOUNT to the intended AWS project ID}"

export AWS_CONFIG_FILE="${AWS_CONFIG_FILE:-$HOME/.aws/config.bak-20261221T113725Z}"
export AWS_PROFILE="${AWS_PROFILE:-agent-toolkit-new}"
export AWS_REGION="${AWS_REGION:-us-east-2}"

command -v git >/dev/null 2>&1 || die "Git is required."
command -v npm >/dev/null 2>&1 || die "npm is required."
command -v aws >/dev/null 2>&1 || die "AWS CLI is required."
[[ "$AWS_REGION" == "us-east-2" ]] || die "This project is deployed in us-east-2; set AWS_REGION accordingly."
git rev-parse --show-toplevel >/dev/null 2>&1 || die "Not inside a Git repository."
[[ -f package.json ]] || die "package.json not found in $APP_DIR."
git show-ref --verify --quiet refs/heads/preview-test || die "Local preview-test branch not found."
[[ "$(git branch --show-current)" == "preview-test" ]] || die "Switch to preview-test before running this script."

echo "== 1. AWS identity check =="
aws sts get-caller-identity
account_id="$(aws sts get-caller-identity --query Account --output text)"
[[ "$account_id" == "$EXPECTED_ACCOUNT" ]] || die "Profile $AWS_PROFILE resolved to account $account_id, expected $EXPECTED_ACCOUNT. Set EXPECTED_ACCOUNT if this is intended."

check_clean() {
  local changes
  changes="$(git status --porcelain --untracked-files=all)"
  if [[ -n "$changes" ]]; then
    printf '%s\n' "$changes" >&2
    die "Commit or stash these changes first."
  fi
}

echo "== 2. Repository checks =="
check_clean

if [[ -f src/ssoConfig.ts ]] && grep -Eiq 'secret|token|password|AKIA[0-9A-Z]{16}' src/ssoConfig.ts; then
  die "src/ssoConfig.ts looks like it contains a secret. Review it before anything is pushed."
fi

git fetch origin main preview-test
if ! git show-ref --verify --quiet refs/heads/main; then
  git branch --track main origin/main
fi
for branch in main preview-test; do
  read -r ahead behind < <(git rev-list --left-right --count "$branch...origin/$branch")
  [[ "$ahead" == "0" && "$behind" == "0" ]] || die "$branch differs from origin/$branch (ahead $ahead, behind $behind). Push or pull it first."
done

echo "== 3. Build preview-test =="
git checkout preview-test
if [[ -f package-lock.json ]]; then npm ci; else npm install; fi
npm run build
check_clean

echo
echo "This will merge preview-test into main, push main to GitHub,"
echo "and deploy to the production environment (account $account_id, region $AWS_REGION)."
echo "Pushing main may also start a Git-triggered Amplify build."
read -r -p "Continue with production deployment? [y/N] " answer || answer=""
if [[ "$answer" != "y" && "$answer" != "Y" ]]; then
  echo "Cancelled. Nothing was merged, pushed or deployed."
  exit 0
fi

echo "== 4. Merge into main =="
git checkout main
git merge --no-ff --no-edit origin/preview-test || die "Merge failed. Resolve the conflict before continuing; nothing was pushed."

echo "== 5. Build main =="
if ! git diff --quiet preview-test HEAD -- package.json package-lock.json; then
  if [[ -f package-lock.json ]]; then npm ci; else npm install; fi
fi
npm run build

echo "== 6. Push main =="
git push origin main

echo "== 7. Deploy to production =="
aws amplifygen3 deploy --prebuilt dist --env production

git checkout preview-test
echo
echo "Done. Use the deployment URL printed above to check the application."
