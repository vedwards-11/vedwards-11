#!/usr/bin/env zsh
setopt errexit nounset pipefail

: "${QDM001_ACCOUNT:?Set QDM001_ACCOUNT to the expected commercial account ID}"
: "${QDM001_BUCKET:?Set QDM001_BUCKET to the commercial archive bucket}"
: "${QDM001_BUCKET_OWNER:?Set QDM001_BUCKET_OWNER to the expected bucket owner account ID}"
[[ "$QDM001_ACCOUNT" =~ '^[0-9]{12}$' && "$QDM001_BUCKET_OWNER" =~ '^[0-9]{12}$' ]] || {
  print -u2 "ERROR: account IDs must contain exactly 12 digits"
  exit 1
}
command -v aws >/dev/null || { print -u2 "ERROR: AWS CLI is required"; exit 1; }
command -v jq >/dev/null || { print -u2 "ERROR: jq is required"; exit 1; }

export AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true AWS_PAGER="" AWS_CLI_AUTO_PROMPT=off
AWS=(aws --profile aws-project-us-east-2 --region us-east-2)
identity="$("${AWS[@]}" sts get-caller-identity --output json)"
account="$(print -r -- "$identity" | jq -er '.Account')"
arn="$(print -r -- "$identity" | jq -er '.Arn')"
[[ "$account" == "$QDM001_ACCOUNT" && "$arn" == "arn:aws:"* ]] || {
  print -u2 "ERROR: caller is not the expected commercial account"
  exit 1
}
location="$("${AWS[@]}" s3api get-bucket-location --bucket "$QDM001_BUCKET" \
  --expected-bucket-owner "$QDM001_BUCKET_OWNER" --query LocationConstraint --output text)"
[[ "$location" == "us-east-2" ]] || {
  print -u2 "ERROR: QDM001 bucket is not in us-east-2"
  exit 1
}
print "Commercial identity, bucket owner and bucket region verified; no scripts were run."
